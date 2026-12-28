package com.apisecurity.monitor.ml.feature;

import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class HttpBehaviorWindowTest {

    private static final Instant START = Instant.parse("2026-11-27T10:00:00Z");

    @Test
    void alignsTimestampToUtcEpochMinute() {
        HttpBehaviorWindow window = HttpBehaviorWindow.containing(
                Instant.parse("2026-11-27T10:00:59.999999999Z"));

        assertThat(window.start()).isEqualTo(START);
        assertThat(window.end()).isEqualTo(Instant.parse("2026-11-27T10:01:00Z"));
    }

    @Test
    void alignsPreEpochTimestampUsingFloorSemantics() {
        HttpBehaviorWindow window = HttpBehaviorWindow.containing(Instant.parse("1969-12-31T23:59:59.500Z"));

        assertThat(window.start()).isEqualTo(Instant.parse("1969-12-31T23:59:00Z"));
        assertThat(window.end()).isEqualTo(Instant.parse("1970-01-01T00:00:00Z"));
    }

    @Test
    void containsInclusiveStartAndExclusiveEnd() {
        HttpBehaviorWindow window = new HttpBehaviorWindow(START, START.plusSeconds(60));

        assertThat(window.contains(START)).isTrue();
        assertThat(window.contains(START.plusSeconds(60).minusNanos(1))).isTrue();
        assertThat(window.contains(START.plusSeconds(60))).isFalse();
    }

    @Test
    void enforcesCanonicalAlignmentAndDuration() {
        assertThatThrownBy(() -> new HttpBehaviorWindow(START.plusSeconds(1), START.plusSeconds(61)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("aligned");
        assertThatThrownBy(() -> new HttpBehaviorWindow(START, START.plusSeconds(30)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("60-second");
    }

    @Test
    void finalizesExactlyTenSecondsAfterWindowEnd() {
        HttpBehaviorWindow window = new HttpBehaviorWindow(START, START.plusSeconds(60));

        assertThat(window.finalizationTime()).isEqualTo(START.plusSeconds(70));
        assertThat(window.isFinalizedAt(START.plusSeconds(70).minusNanos(1))).isFalse();
        assertThat(window.isFinalizedAt(START.plusSeconds(70))).isTrue();
        assertThat(window.isFinalized(Clock.fixed(START.plusSeconds(70), ZoneOffset.UTC))).isTrue();
    }
}
