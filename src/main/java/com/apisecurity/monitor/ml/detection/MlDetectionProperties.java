package com.apisecurity.monitor.ml.detection;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "ml.detection")
public class MlDetectionProperties {

    private static final long MAX_SCHEDULER_DELAY_MILLIS = 3_600_000L;
    private static final long MAX_EXECUTION_MILLIS = 300_000L;
    private static final int MAX_LOOKBACK_WINDOWS = 60;
    private static final int MAX_CLIENTS_PER_WINDOW = 100_000;
    private static final int MAX_REQUESTS_PER_CLIENT = 1_000_000;

    private boolean enabled;
    private long fixedDelayMillis = 60_000L;
    private long initialDelayMillis = 10_000L;
    private long maxExecutionMillis = 45_000L;
    private int lookbackWindows = 2;
    private int maxClientsPerWindow = 1_000;
    private int maxRequestsPerClient = 10_000;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public long getFixedDelayMillis() {
        return fixedDelayMillis;
    }

    public void setFixedDelayMillis(long fixedDelayMillis) {
        this.fixedDelayMillis = requireRange(
                fixedDelayMillis, 1_000L, MAX_SCHEDULER_DELAY_MILLIS,
                "ML detection fixed delay");
    }

    public long getInitialDelayMillis() {
        return initialDelayMillis;
    }

    public void setInitialDelayMillis(long initialDelayMillis) {
        this.initialDelayMillis = requireRange(
                initialDelayMillis, 0L, MAX_SCHEDULER_DELAY_MILLIS,
                "ML detection initial delay");
    }

    public long getMaxExecutionMillis() {
        return maxExecutionMillis;
    }

    public void setMaxExecutionMillis(long maxExecutionMillis) {
        this.maxExecutionMillis = requireRange(
                maxExecutionMillis, 1_000L, MAX_EXECUTION_MILLIS,
                "ML detection maximum execution time");
    }

    public int getLookbackWindows() {
        return lookbackWindows;
    }

    public void setLookbackWindows(int lookbackWindows) {
        this.lookbackWindows = requireRange(lookbackWindows, 1, MAX_LOOKBACK_WINDOWS, "ML detection lookback windows");
    }

    public int getMaxClientsPerWindow() {
        return maxClientsPerWindow;
    }

    public void setMaxClientsPerWindow(int maxClientsPerWindow) {
        this.maxClientsPerWindow = requireRange(
                maxClientsPerWindow, 1, MAX_CLIENTS_PER_WINDOW, "ML detection clients per window");
    }

    public int getMaxRequestsPerClient() {
        return maxRequestsPerClient;
    }

    public void setMaxRequestsPerClient(int maxRequestsPerClient) {
        this.maxRequestsPerClient = requireRange(
                maxRequestsPerClient, 1, MAX_REQUESTS_PER_CLIENT, "ML detection requests per client");
    }

    private long requireRange(long value, long minimum, long maximum, String name) {
        if (value < minimum || value > maximum) {
            throw new IllegalArgumentException(name + " must be between " + minimum + " and " + maximum);
        }
        return value;
    }

    private int requireRange(int value, int minimum, int maximum, String name) {
        if (value < minimum || value > maximum) {
            throw new IllegalArgumentException(name + " must be between " + minimum + " and " + maximum);
        }
        return value;
    }
}
