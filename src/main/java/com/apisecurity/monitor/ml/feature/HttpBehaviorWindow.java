package com.apisecurity.monitor.ml.feature;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

public record HttpBehaviorWindow(Instant start, Instant end) {

    public static final Duration DURATION = Duration.ofSeconds(60);
    public static final Duration FINALIZATION_DELAY = Duration.ofSeconds(10);

    public HttpBehaviorWindow {
        Objects.requireNonNull(start, "Window start must not be null");
        Objects.requireNonNull(end, "Window end must not be null");
        if (start.getNano() != 0 || Math.floorMod(start.getEpochSecond(), DURATION.toSeconds()) != 0) {
            throw new IllegalArgumentException("Window start must be aligned to a UTC epoch minute");
        }
        if (!end.equals(start.plus(DURATION))) {
            throw new IllegalArgumentException("Window must have the canonical 60-second duration");
        }
    }

    public static HttpBehaviorWindow containing(Instant timestamp) {
        Objects.requireNonNull(timestamp, "Timestamp must not be null");
        long alignedEpochSecond = Math.floorDiv(timestamp.getEpochSecond(), DURATION.toSeconds())
                * DURATION.toSeconds();
        Instant start = Instant.ofEpochSecond(alignedEpochSecond);
        return new HttpBehaviorWindow(start, start.plus(DURATION));
    }

    public Instant finalizationTime() {
        return end.plus(FINALIZATION_DELAY);
    }

    public boolean isFinalizedAt(Instant timestamp) {
        Objects.requireNonNull(timestamp, "Validation timestamp must not be null");
        return !timestamp.isBefore(finalizationTime());
    }

    public boolean isFinalized(Clock clock) {
        Objects.requireNonNull(clock, "Clock must not be null");
        return isFinalizedAt(clock.instant());
    }

    public boolean contains(Instant timestamp) {
        Objects.requireNonNull(timestamp, "Timestamp must not be null");
        return !timestamp.isBefore(start) && timestamp.isBefore(end);
    }
}
