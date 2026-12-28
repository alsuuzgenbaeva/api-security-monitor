package com.apisecurity.monitor.dataset;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureExtractor;
import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureSchema;
import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureVector;
import com.apisecurity.monitor.ml.feature.HttpBehaviorWindow;
import com.apisecurity.monitor.ml.feature.RequestFeatureInput;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Instant;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;

@Component
@ConditionalOnProperty(name = "dataset.export.enabled", havingValue = "true")
public final class DatasetExportCommand implements CommandLineRunner {

    public static final String DATASET_SCHEMA_VERSION = "behavior-dataset/1.0.0";
    private static final String LOOPBACK_CLIENT = "127.0.0.1";
    private static final String GENERATOR_SCHEMA_VERSION = "traffic-generator/1.0.0";
    private static final Set<String> KNOWN_SCENARIOS = Set.of(
            "normal",
            "legitimate_high_frequency",
            "benign_burst",
            "varied_endpoints_methods",
            "occasional_benign_errors",
            "excessive_request_activity",
            "endpoint_diversity",
            "abnormal_error_rate",
            "combined_behavioral_anomalies"
    );

    private final ObjectMapper objectMapper;
    private final JdbcTemplate jdbcTemplate;
    private final HttpBehaviorFeatureExtractor extractor;
    private final ConfigurableApplicationContext applicationContext;
    private final Path metadataDirectory;
    private final Path outputDirectory;
    private final int minimumValidWindows;
    private final int requiredRunCount;

    public DatasetExportCommand(
            ObjectMapper objectMapper,
            JdbcTemplate jdbcTemplate,
            HttpBehaviorFeatureExtractor extractor,
            ConfigurableApplicationContext applicationContext,
            @Value("${dataset.export.metadata-directory}") String metadataDirectory,
            @Value("${dataset.export.output-directory}") String outputDirectory,
            @Value("${dataset.export.minimum-valid-windows:1}") int minimumValidWindows,
            @Value("${dataset.export.required-run-count:1}") int requiredRunCount
    ) {
        this.objectMapper = objectMapper;
        this.jdbcTemplate = jdbcTemplate;
        this.extractor = extractor;
        this.applicationContext = applicationContext;
        this.metadataDirectory = Path.of(metadataDirectory).toAbsolutePath().normalize();
        this.outputDirectory = Path.of(outputDirectory).toAbsolutePath().normalize();
        this.minimumValidWindows = minimumValidWindows;
        this.requiredRunCount = requiredRunCount;
    }

    @Override
    public void run(String... args) throws Exception {
        ExportResult result = export();
        if (!result.issues().isEmpty()
                || result.validRunCount() < requiredRunCount
                || result.validWindowCount() < minimumValidWindows) {
            throw new IllegalStateException("Dataset validation failed; see "
                    + outputDirectory.resolve("validation.json"));
        }
        applicationContext.close();
    }

    private ExportResult export() throws IOException {
        Files.createDirectories(outputDirectory);
        for (String filename : List.of("dataset.csv", "provenance.csv", "validation.json")) {
            if (Files.exists(outputDirectory.resolve(filename))) {
                throw new IOException("Refusing to overwrite existing dataset artifact: " + filename);
            }
        }
        List<Path> metadataFiles;
        try (Stream<Path> paths = Files.list(metadataDirectory)) {
            metadataFiles = paths
                    .filter(Files::isDirectory)
                    .map(path -> path.resolve("run-metadata.json"))
                    .filter(Files::isRegularFile)
                    .sorted()
                    .toList();
        }
        List<String> issues = new ArrayList<>();
        List<DatasetRow> datasetRows = new ArrayList<>();
        List<ProvenanceRow> provenanceRows = new ArrayList<>();
        Set<String> runIds = new HashSet<>();
        Set<String> runGroups = new HashSet<>();
        int validRunCount = 0;

        for (Path metadataFile : metadataFiles) {
            Map<String, Object> metadata;
            try {
                metadata = objectMapper.readValue(metadataFile.toFile(), objectMapper.getTypeFactory()
                        .constructMapType(Map.class, String.class, Object.class));
            } catch (Exception exception) {
                issues.add(metadataFile + ": unreadable metadata: " + exception.getMessage());
                continue;
            }
            String runId = text(metadata, "run_id");
            String runGroupId = text(metadata, "run_group_id");
            String runIssue;
            try {
                runIssue = validateRunMetadata(metadata, metadataFile, runIds, runGroups);
            } catch (Exception exception) {
                runIssue = metadataFile + ": invalid metadata: " + exception.getMessage();
            }
            if (runIssue != null) {
                issues.add(runIssue);
                continue;
            }
            runIds.add(runId);
            runGroups.add(runGroupId);

            List<Map<String, Object>> windows = windows(metadata);
            List<DatasetRow> runRows = new ArrayList<>();
            List<ProvenanceRow> runProvenance = new ArrayList<>();
            String windowIssue = null;
            for (int index = 0; index < windows.size(); index++) {
                Map<String, Object> windowMetadata = windows.get(index);
                Instant start = instant(windowMetadata, "window_start_utc");
                Instant end = instant(windowMetadata, "window_end_utc");
                try {
                    HttpBehaviorWindow window = new HttpBehaviorWindow(start, end);
                    if (!window.isFinalized(java.time.Clock.systemUTC())) {
                        throw new IllegalArgumentException("window is not finalized");
                    }
                    List<RequestFeatureInput> persisted = persistedRows(start, end);
                    windowIssue = reconcileWindow(metadata, persisted, window, index);
                    if (windowIssue != null) {
                        break;
                    }
                    HttpBehaviorFeatureVector vector = extractor.extract(LOOPBACK_CLIENT, window, persisted)
                            .orElseThrow(() -> new IllegalArgumentException("window is empty"));
                    runRows.add(new DatasetRow(text(metadata, "ground_truth_label"), vector));
                    runProvenance.add(new ProvenanceRow(
                            runId,
                            runGroupId,
                            text(metadata, "scenario_id"),
                            text(metadata, "behavior_class"),
                            index,
                            start,
                            end,
                            persisted.size(),
                            "valid"
                    ));
                } catch (Exception exception) {
                    windowIssue = "window " + index + ": " + exception.getMessage();
                    break;
                }
            }
            if (windowIssue != null) {
                issues.add(runId + ": " + windowIssue);
                continue;
            }
            validRunCount++;
            datasetRows.addAll(runRows);
            provenanceRows.addAll(runProvenance);
        }

        if (datasetRows.size() != provenanceRows.size()) {
            throw new IllegalStateException("Dataset and provenance row counts do not correspond");
        }
        writeDataset(datasetRows);
        writeProvenance(provenanceRows);
        writeValidation(metadataFiles.size(), validRunCount, datasetRows.size(), issues);
        return new ExportResult(validRunCount, datasetRows.size(), issues);
    }

    private String validateRunMetadata(
            Map<String, Object> metadata,
            Path metadataFile,
            Set<String> runIds,
            Set<String> runGroups
    ) {
        String runId = text(metadata, "run_id");
        String runGroupId = text(metadata, "run_group_id");
        if (!GENERATOR_SCHEMA_VERSION.equals(metadata.get("schema_version"))) {
            return metadataFile + ": unsupported generator schema";
        }
        if (runId.isBlank() || runGroupId.isBlank() || runIds.contains(runId) || runGroups.contains(runGroupId)) {
            return metadataFile + ": duplicate or missing run identity";
        }
        if (!("normal".equals(metadata.get("ground_truth_label"))
                || "anomalous".equals(metadata.get("ground_truth_label")))) {
            return runId + ": invalid ground-truth label";
        }
        if (!KNOWN_SCENARIOS.contains(text(metadata, "scenario_id"))) {
            return runId + ": unknown scenario identifier";
        }
        if (!"scenario_configuration".equals(metadata.get("ground_truth_source"))) {
            return runId + ": ground truth is not scenario metadata";
        }
        Map<String, Object> target = map(metadata, "target");
        if (!Boolean.TRUE.equals(target.get("loopback_only")) || !isLoopbackOrigin(text(target, "origin"))) {
            return runId + ": target is not the approved loopback origin";
        }
        if (!"completed".equals(metadata.get("completion_status"))) {
            return runId + ": run is incomplete or interrupted";
        }
        Map<String, Object> limits = map(metadata, "limits");
        double duration = number(limits, "duration_seconds").doubleValue();
        if (duration < 60 || duration % 60 != 0) {
            return runId + ": run does not contain complete 60-second windows";
        }
        Map<String, Object> alignment = map(metadata, "alignment");
        if (!Boolean.TRUE.equals(alignment.get("enabled"))
                || !HttpBehaviorFeatureSchema.ID.equals(alignment.get("feature_schema"))) {
            return runId + ": canonical alignment metadata is missing";
        }
        List<Map<String, Object>> alignedWindows = windows(metadata);
        int expectedWindowCount = (int) (duration / 60);
        if (alignedWindows.size() != expectedWindowCount) {
            return runId + ": alignment does not describe every 60-second window";
        }
        Instant previousEnd = null;
        for (int index = 0; index < alignedWindows.size(); index++) {
            Map<String, Object> alignedWindow = alignedWindows.get(index);
            Instant start = instant(alignedWindow, "window_start_utc");
            Instant end = instant(alignedWindow, "window_end_utc");
            if (integer(alignedWindow, "index") != index
                    || start == null
                    || end == null
                    || !end.equals(start.plusSeconds(60))
                    || start.getNano() != 0
                    || Math.floorMod(start.getEpochSecond(), 60) != 0
                    || (previousEnd != null && !previousEnd.equals(start))) {
                return runId + ": alignment windows are not consecutive canonical UTC windows";
            }
            previousEnd = end;
        }
        List<Map<String, Object>> requests = maps(metadata, "requests");
        int planned = integer(metadata, "planned_request_count");
        if (planned < 1 || requests.size() != planned
                || integer(metadata, "actual_request_count") != planned
                || integer(metadata, "completed_request_count") != planned
                || integer(metadata, "launched_request_count") != planned
                || integer(metadata, "in_flight_request_count") != 0
                || integer(metadata, "abandoned_request_count") != 0
                || integer(metadata, "unscheduled_request_count") != 0) {
            return runId + ": request outcomes do not describe a complete run";
        }
        Set<Integer> sequences = new HashSet<>();
        int requestsInsideWindows = 0;
        for (Map<String, Object> request : requests) {
            int sequence = integer(request, "sequence");
            Instant startedAt = instant(request, "started_at_utc");
            Instant completedAt = instant(request, "completed_at_utc");
            if (!sequences.add(sequence)
                    || request.get("status") == null
                    || !text(request, "outcome").startsWith("http_")
                    || startedAt == null
                    || completedAt == null
                    || completedAt.isBefore(startedAt)) {
                return runId + ": request result is incomplete or non-HTTP";
            }
            if (alignedWindows.stream().anyMatch(window -> {
                Instant start = instant(window, "window_start_utc");
                Instant end = instant(window, "window_end_utc");
                return !startedAt.isBefore(start) && startedAt.isBefore(end);
            })) {
                requestsInsideWindows++;
            }
        }
        if (requestsInsideWindows != planned) {
            return runId + ": request timestamps do not fill the declared aligned windows";
        }
        return null;
    }

    private String reconcileWindow(
            Map<String, Object> metadata,
            List<RequestFeatureInput> persisted,
            HttpBehaviorWindow window,
            int index
    ) {
        List<Map<String, Object>> requests = maps(metadata, "requests");
        List<Map<String, Object>> expected = requests.stream()
                .filter(request -> window.contains(instant(request, "started_at_utc")))
                .toList();
        if (expected.isEmpty() || persisted.isEmpty()) {
            return "window " + index + ": empty generator or persisted request set";
        }
        if (expected.size() != persisted.size()) {
            return "window " + index + ": generator/persisted request counts differ";
        }
        Map<Integer, Integer> expectedStatuses = statusCounts(expected);
        Map<Integer, Integer> persistedStatuses = new TreeMap<>();
        Map<String, Integer> expectedMethods = methodCounts(expected);
        Map<String, Integer> persistedMethods = new TreeMap<>();
        for (RequestFeatureInput input : persisted) {
            if (!LOOPBACK_CLIENT.equals(input.clientIp())) {
                return "window " + index + ": non-loopback client data or contamination detected";
            }
            persistedStatuses.merge(input.responseStatus(), 1, Integer::sum);
            persistedMethods.merge(input.httpMethod(), 1, Integer::sum);
        }
        if (!expectedStatuses.equals(persistedStatuses) || !expectedMethods.equals(persistedMethods)) {
            return "window " + index + ": generator outcomes do not match persisted request logs";
        }
        return null;
    }

    private List<RequestFeatureInput> persistedRows(Instant start, Instant end) {
        return jdbcTemplate.query(
                "select id, requested_at, client_ip, http_method, request_path, response_status, duration_ms "
                        + "from api_request_log where requested_at >= ? and requested_at < ? "
                        + "order by requested_at asc, id asc",
                (resultSet, rowNumber) -> new RequestFeatureInput(
                        resultSet.getLong("id"),
                        resultSet.getTimestamp("requested_at").toInstant(),
                        resultSet.getString("client_ip"),
                        resultSet.getString("http_method"),
                        resultSet.getString("request_path"),
                        resultSet.getInt("response_status"),
                        resultSet.getLong("duration_ms")
                ),
                Timestamp.from(start), Timestamp.from(end)
        );
    }

    private void writeDataset(List<DatasetRow> rows) throws IOException {
        List<String> lines = new ArrayList<>();
        List<String> header = new ArrayList<>();
        header.add("dataset_row_index");
        header.add("dataset_schema_version");
        header.add("ground_truth_label");
        header.addAll(HttpBehaviorFeatureSchema.features().stream().map(HttpBehaviorFeatureSchema.Feature::name).toList());
        lines.add(String.join(",", header));
        for (int index = 0; index < rows.size(); index++) {
            DatasetRow row = rows.get(index);
            List<String> values = new ArrayList<>();
            values.add(Integer.toString(index + 1));
            values.add(DATASET_SCHEMA_VERSION);
            values.add(csv(row.label()));
            for (Number value : row.vector().orderedValues()) {
                values.add(value.toString());
            }
            lines.add(String.join(",", values));
        }
        writeAtomically(outputDirectory.resolve("dataset.csv"), String.join("\n", lines) + "\n");
    }

    private void writeProvenance(List<ProvenanceRow> rows) throws IOException {
        List<String> lines = new ArrayList<>();
        lines.add("dataset_row_index,dataset_schema_version,run_id,run_group_id,scenario_id,behavior_class,window_index,"
                + "window_start_utc,window_end_utc,persisted_request_count,validation_status");
        for (int index = 0; index < rows.size(); index++) {
            ProvenanceRow row = rows.get(index);
            lines.add(String.join(",", Integer.toString(index + 1), DATASET_SCHEMA_VERSION,
                    csv(row.runId()), csv(row.runGroupId()),
                    csv(row.scenarioId()), csv(row.behaviorClass()), Integer.toString(row.windowIndex()),
                    row.windowStart().toString(), row.windowEnd().toString(),
                    Integer.toString(row.persistedRequestCount()), row.validationStatus()));
        }
        writeAtomically(outputDirectory.resolve("provenance.csv"), String.join("\n", lines) + "\n");
    }

    private void writeValidation(int metadataCount, int validRunCount, int validWindowCount,
                                 List<String> issues) throws IOException {
        Map<String, Object> validation = new HashMap<>();
        validation.put("dataset_schema_version", DATASET_SCHEMA_VERSION);
        validation.put("feature_schema", HttpBehaviorFeatureSchema.ID);
        validation.put("metadata_run_count", metadataCount);
        validation.put("valid_run_count", validRunCount);
        validation.put("valid_window_count", validWindowCount);
        validation.put("dataset_provenance_row_correspondence", true);
        validation.put("predictor_row_count", validWindowCount);
        validation.put("required_run_count", requiredRunCount);
        validation.put("minimum_valid_windows", minimumValidWindows);
        validation.put("issues", issues);
        writeAtomically(outputDirectory.resolve("validation.json"),
                objectMapper.writerWithDefaultPrettyPrinter().writeValueAsString(validation) + "\n");
    }

    private static void writeAtomically(Path destination, String content) throws IOException {
        Path temporary = destination.resolveSibling(destination.getFileName() + ".tmp");
        Files.writeString(temporary, content, StandardCharsets.UTF_8);
        Files.move(temporary, destination);
    }

    private static Map<Integer, Integer> statusCounts(List<Map<String, Object>> rows) {
        Map<Integer, Integer> counts = new TreeMap<>();
        for (Map<String, Object> row : rows) {
            counts.merge(integer(row, "status"), 1, Integer::sum);
        }
        return counts;
    }

    private static Map<String, Integer> methodCounts(List<Map<String, Object>> rows) {
        Map<String, Integer> counts = new TreeMap<>();
        for (Map<String, Object> row : rows) {
            counts.merge(text(row, "method"), 1, Integer::sum);
        }
        return counts;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Map<String, Object> source, String key) {
        Object value = source.get(key);
        return value instanceof Map<?, ?> ? (Map<String, Object>) value : Map.of();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> maps(Map<String, Object> source, String key) {
        Object value = source.get(key);
        if (!(value instanceof List<?> values)) {
            return List.of();
        }
        return values.stream().filter(Map.class::isInstance).map(valueMap -> (Map<String, Object>) valueMap).toList();
    }

    private static String text(Map<String, Object> source, String key) {
        Object value = source.get(key);
        return value == null ? "" : value.toString();
    }

    private static Number number(Map<String, Object> source, String key) {
        Object value = source.get(key);
        return value instanceof Number number ? number : 0;
    }

    private static int integer(Map<String, Object> source, String key) {
        return number(source, key).intValue();
    }

    private static Instant instant(Map<String, Object> source, String key) {
        String value = text(source, key);
        return value.isBlank() ? null : Instant.parse(value);
    }

    private static String csv(String value) {
        if (value.indexOf(',') >= 0 || value.indexOf('"') >= 0 || value.indexOf('\n') >= 0) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    private static boolean isLoopbackOrigin(String value) {
        try {
            URI uri = URI.create(value);
            return "http".equals(uri.getScheme())
                    && uri.getUserInfo() == null
                    && (uri.getPath() == null || uri.getPath().isEmpty() || "/".equals(uri.getPath()))
                    && uri.getQuery() == null
                    && uri.getFragment() == null
                    && "127.0.0.1".equals(uri.getHost());
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    private static List<Map<String, Object>> windows(Map<String, Object> metadata) {
        return maps(map(metadata, "alignment"), "windows");
    }

    private record DatasetRow(String label, HttpBehaviorFeatureVector vector) {
    }

    private record ProvenanceRow(
            String runId,
            String runGroupId,
            String scenarioId,
            String behaviorClass,
            int windowIndex,
            Instant windowStart,
            Instant windowEnd,
            int persistedRequestCount,
            String validationStatus
    ) {
    }

    private record ExportResult(int validRunCount, int validWindowCount, List<String> issues) {
    }
}
