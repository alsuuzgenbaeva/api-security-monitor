package com.apisecurity.monitor.securityevent.repository;

import com.apisecurity.monitor.securityevent.model.SecurityEvent;
import com.apisecurity.monitor.securityevent.model.SecurityEventType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.time.Instant;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long>, JpaSpecificationExecutor<SecurityEvent> {

    boolean existsByDeduplicationKey(String deduplicationKey);

    boolean existsByEventTypeAndClientIpAndOccurredAtGreaterThanEqual(
            SecurityEventType eventType,
            String clientIp,
            Instant cutoff
    );

    long countByOccurredAtGreaterThanEqual(Instant cutoff);

    long countByEventType(SecurityEventType eventType);

    long countByEventTypeAndOccurredAtGreaterThanEqual(SecurityEventType eventType, Instant cutoff);
}
