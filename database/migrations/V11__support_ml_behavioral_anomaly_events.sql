-- Phase 12.3 additive upgrade for an existing Phase 10 security_event table.
-- Existing rows and rule-based event columns are preserved. The DO block is
-- idempotent so it is safe to validate repeatedly on a disposable database.
DO $phase_11_upgrade$
DECLARE
    target_table regclass := to_regclass(format('%I.%I', current_schema(), 'security_event'));
    event_type_attribute_number smallint;
    event_type_is_not_null boolean;
    event_type_data_type text;
    column_data_type text;
    column_is_not_null boolean;
    constraint_record record;
    literal_count integer;
    only_phase_10_values boolean;
    only_phase_11_values boolean;
    compatible_constraint_found boolean := false;
    canonical_constraint_name constant name := 'ck_security_event_event_type_values';
    ml_evidence_constraint_name constant name := 'ck_security_event_ml_evidence_values';
    phase_10_values constant text[] := ARRAY[
        'EXCESSIVE_REQUESTS',
        'XSS_ATTEMPT',
        'SQL_INJECTION_ATTEMPT',
        'BRUTE_FORCE_ATTEMPT',
        'ENDPOINT_SCANNING',
        'ABNORMAL_ERROR_RATE'
    ];
    phase_11_values constant text[] := ARRAY[
        'EXCESSIVE_REQUESTS',
        'XSS_ATTEMPT',
        'SQL_INJECTION_ATTEMPT',
        'BRUTE_FORCE_ATTEMPT',
        'ENDPOINT_SCANNING',
        'ABNORMAL_ERROR_RATE',
        'ML_BEHAVIORAL_ANOMALY'
    ];
BEGIN
    IF target_table IS NULL THEN
        RAISE EXCEPTION 'Expected table %.security_event does not exist', current_schema();
    END IF;

    SELECT attribute.attnum, attribute.attnotnull, format_type(attribute.atttypid, attribute.atttypmod)
    INTO event_type_attribute_number, event_type_is_not_null, event_type_data_type
    FROM pg_attribute attribute
    WHERE attribute.attrelid = target_table
      AND attribute.attname = 'event_type'
      AND NOT attribute.attisdropped;

    IF event_type_attribute_number IS NULL THEN
        RAISE EXCEPTION 'Expected column %.security_event.event_type does not exist', current_schema();
    END IF;
    IF event_type_data_type <> 'character varying(64)' OR NOT event_type_is_not_null THEN
        RAISE EXCEPTION
            'Unexpected security_event.event_type mapping: type %, not-null %. Expected character varying(64) NOT NULL',
            event_type_data_type, event_type_is_not_null;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_index index_entry
        JOIN pg_attribute attribute
          ON attribute.attrelid = index_entry.indrelid
         AND attribute.attnum = ANY (index_entry.indkey)
        WHERE index_entry.indrelid = target_table
          AND index_entry.indisunique
          AND attribute.attname = 'deduplication_key'
    ) THEN
        RAISE EXCEPTION
            'Expected a database-enforced unique index for %.security_event.deduplication_key',
            current_schema();
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_window_start' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_window_start timestamp with time zone', target_table);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_window_end' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_window_end timestamp with time zone', target_table);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_model_name' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_model_name character varying(64)', target_table);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_model_version' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_model_version character varying(128)', target_table);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_feature_schema' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_feature_schema character varying(128)', target_table);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_anomaly_score' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_anomaly_score double precision', target_table);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = target_table AND attname = 'ml_decision_threshold' AND NOT attisdropped) THEN
        EXECUTE format('ALTER TABLE %s ADD COLUMN ml_decision_threshold double precision', target_table);
    END IF;

    FOR constraint_record IN
        SELECT constraint_entry.conname, pg_get_constraintdef(constraint_entry.oid) AS definition
        FROM pg_constraint constraint_entry
        WHERE constraint_entry.conrelid = target_table
          AND constraint_entry.contype = 'c'
          AND constraint_entry.conkey = ARRAY[event_type_attribute_number]::smallint[]
    LOOP
        SELECT count(*),
               coalesce(bool_and(matches[1] = ANY (phase_10_values)), false),
               coalesce(bool_and(matches[1] = ANY (phase_11_values)), false)
        INTO literal_count, only_phase_10_values, only_phase_11_values
        FROM regexp_matches(constraint_record.definition, '''([^'']+)''', 'g') matches;

        IF literal_count = cardinality(phase_11_values) AND only_phase_11_values THEN
            compatible_constraint_found := true;
        ELSIF literal_count = cardinality(phase_10_values) AND only_phase_10_values THEN
            EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', target_table, constraint_record.conname);
        ELSIF constraint_record.definition LIKE '%ML_BEHAVIORAL_ANOMALY%'
                OR constraint_record.definition LIKE '%ABNORMAL_ERROR_RATE%'
                OR constraint_record.definition LIKE '%ENDPOINT_SCANNING%' THEN
            RAISE EXCEPTION 'Unexpected event_type constraint %: %',
                constraint_record.conname, constraint_record.definition;
        END IF;
    END LOOP;

    IF NOT compatible_constraint_found THEN
        IF EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conrelid = target_table AND conname = canonical_constraint_name
        ) THEN
            RAISE EXCEPTION 'Constraint % already exists but is not the expected Phase 11 event_type check',
                canonical_constraint_name;
        END IF;
        EXECUTE format(
            'ALTER TABLE %s ADD CONSTRAINT %I CHECK (event_type IN (%L, %L, %L, %L, %L, %L, %L)) NOT VALID',
            target_table,
            canonical_constraint_name,
            'EXCESSIVE_REQUESTS',
            'XSS_ATTEMPT',
            'SQL_INJECTION_ATTEMPT',
            'BRUTE_FORCE_ATTEMPT',
            'ENDPOINT_SCANNING',
            'ABNORMAL_ERROR_RATE',
            'ML_BEHAVIORAL_ANOMALY');
        EXECUTE format('ALTER TABLE %s VALIDATE CONSTRAINT %I', target_table, canonical_constraint_name);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = target_table AND conname = ml_evidence_constraint_name
    ) THEN
        EXECUTE format(
            'ALTER TABLE %s ADD CONSTRAINT %I CHECK (
                event_type <> %L OR (
                    ml_window_start IS NOT NULL
                    AND ml_window_end = ml_window_start + interval ''60 seconds''
                    AND window_seconds = 60
                    AND ml_model_name IS NOT NULL
                    AND ml_model_version IS NOT NULL
                    AND ml_feature_schema = ''api-behavior-window/1.0.0''
                    AND ml_anomaly_score IS NOT NULL
                    AND ml_decision_threshold IS NOT NULL
                    AND ml_anomaly_score BETWEEN 0.0 AND 1.0
                    AND ml_decision_threshold BETWEEN 0.0 AND 1.0
                )
            ) NOT VALID',
            target_table, ml_evidence_constraint_name, 'ML_BEHAVIORAL_ANOMALY');
        EXECUTE format('ALTER TABLE %s VALIDATE CONSTRAINT %I', target_table, ml_evidence_constraint_name);
    END IF;
END
$phase_11_upgrade$;
