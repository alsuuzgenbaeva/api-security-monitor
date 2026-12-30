package com.apisecurity.monitor.ml.inference;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.time.Duration;
import java.util.Objects;

@Component
@ConfigurationProperties(prefix = "ml.inference")
public class MlInferenceProperties {

    private static final Duration MAX_CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration MAX_RESPONSE_TIMEOUT = Duration.ofSeconds(30);
    private static final int MAX_RESPONSE_BYTES = 1_048_576;

    private boolean enabled;
    private URI serviceUrl = URI.create("http://127.0.0.1:8765");
    private Duration connectTimeout = Duration.ofMillis(500);
    private Duration responseTimeout = Duration.ofSeconds(1);
    private int maxResponseBytes = 16 * 1024;

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public URI getServiceUrl() {
        return serviceUrl;
    }

    public void setServiceUrl(URI serviceUrl) {
        this.serviceUrl = requireLoopbackServiceUrl(serviceUrl);
    }

    public Duration getConnectTimeout() {
        return connectTimeout;
    }

    public void setConnectTimeout(Duration connectTimeout) {
        this.connectTimeout = requireBoundedDuration(
                connectTimeout, "ML inference connect timeout", MAX_CONNECT_TIMEOUT);
    }

    public Duration getResponseTimeout() {
        return responseTimeout;
    }

    public void setResponseTimeout(Duration responseTimeout) {
        this.responseTimeout = requireBoundedDuration(
                responseTimeout, "ML inference response timeout", MAX_RESPONSE_TIMEOUT);
    }

    public int getMaxResponseBytes() {
        return maxResponseBytes;
    }

    public void setMaxResponseBytes(int maxResponseBytes) {
        if (maxResponseBytes < 256 || maxResponseBytes > MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException(
                    "ML inference max response bytes must be between 256 and " + MAX_RESPONSE_BYTES);
        }
        this.maxResponseBytes = maxResponseBytes;
    }

    static URI requireLoopbackServiceUrl(URI value) {
        Objects.requireNonNull(value, "ML inference service URL must not be null");
        if (!"http".equalsIgnoreCase(value.getScheme())
                || value.getUserInfo() != null
                || value.getQuery() != null
                || value.getFragment() != null
                || (value.getPath() != null && !value.getPath().isEmpty() && !"/".equals(value.getPath()))
                || value.getHost() == null
                || !isAllowedLoopbackHost(value.getHost())
                || value.getPort() == 0
                || value.getPort() < -1
                || value.getPort() > 65_535) {
            throw new IllegalArgumentException(
                    "ML inference service URL must be an HTTP loopback URL without credentials or a path");
        }
        return value;
    }

    private static boolean isAllowedLoopbackHost(String host) {
        return "127.0.0.1".equals(host)
                || "localhost".equalsIgnoreCase(host)
                || "::1".equals(host);
    }

    private static Duration requireBoundedDuration(Duration value, String name, Duration maximum) {
        if (value == null || value.isZero() || value.isNegative() || value.compareTo(maximum) > 0
                || value.toMillis() < 1) {
            throw new IllegalArgumentException(name + " must be between one millisecond and " + maximum);
        }
        return value;
    }
}
