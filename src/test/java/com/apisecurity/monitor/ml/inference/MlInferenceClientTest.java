package com.apisecurity.monitor.ml.inference;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureVector;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MlInferenceClientTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private HttpServer server;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void serializesOnlyCanonicalTopLevelFeaturesAndParsesFrozenPrediction() {
        AtomicReference<String> requestBody = new AtomicReference<>();
        server.createContext("/predict", exchange -> {
            requestBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            respond(exchange, 200, validResponse(0.9, true));
        });

        MlInferencePrediction prediction = client(2000).predict(vector()).orElseThrow();
        JsonNode request = readTree(requestBody.get());

        assertThat(request.propertyNames()).containsExactly(
                "feature_schema", "request_count", "unique_path_count", "unique_path_ratio",
                "client_error_ratio", "server_error_ratio", "not_found_ratio", "post_ratio",
                "mean_duration_ms", "max_duration_ms", "std_duration_ms",
                "mean_interarrival_ms", "std_interarrival_ms");
        assertThat(request.get("feature_schema").textValue()).isEqualTo("api-behavior-window/1.0.0");
        assertThat(request.get("request_count").isIntegralNumber()).isTrue();
        assertThat(request.get("unique_path_count").isIntegralNumber()).isTrue();
        assertThat(request.get("mean_duration_ms").isNumber()).isTrue();
        assertThat(request.has("client_ip")).isFalse();
        assertThat(request.has("request_path")).isFalse();
        assertThat(prediction.modelName()).isEqualTo("random_forest");
        assertThat(prediction.anomalyScore()).isEqualTo(0.9);
        assertThat(prediction.anomalous()).isTrue();
    }

    @Test
    void disabledClientDoesNotContactService() {
        AtomicInteger calls = new AtomicInteger();
        server.createContext("/predict", exchange -> {
            calls.incrementAndGet();
            respond(exchange, 200, validResponse(0.9, true));
        });
        MlInferenceProperties properties = properties(2000);
        properties.setEnabled(false);

        assertThat(new MlInferenceClient(MAPPER, properties).predict(vector())).isEmpty();
        assertThat(calls).hasValue(0);
    }

    @Test
    void rejectsRemoteServiceUrlsAndUnboundedTimeouts() {
        MlInferenceProperties properties = new MlInferenceProperties();
        assertThatThrownBy(() -> properties.setServiceUrl(URI.create("http://example.com:8765")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> properties.setServiceUrl(URI.create("https://127.0.0.1:8765")))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> properties.setConnectTimeout(java.time.Duration.ofSeconds(11)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> properties.setResponseTimeout(java.time.Duration.ZERO))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void returnsEmptyForMalformedOrUntrustedResponses() {
        AtomicReference<String> responseBody = new AtomicReference<>();
        server.createContext("/predict", exchange -> respond(exchange, 200, responseBody.get()));
        for (String response : new String[]{
                "not-json",
                "{}",
                "{\"model_name\":\"other\",\"model_version\":\"phase-11.7-11.8/1.0.0\","
                        + "\"feature_schema\":\"api-behavior-window/1.0.0\",\"anomaly_score\":0.9,"
                        + "\"decision_threshold\":0.255,\"anomalous\":true}",
                "{\"model_name\":\"random_forest\",\"model_version\":\"phase-11.7-11.8/1.0.0\","
                        + "\"feature_schema\":\"api-behavior-window/1.0.0\",\"anomaly_score\":0.9,"
                        + "\"decision_threshold\":0.255,\"anomalous\":true,\"extra\":1}",
                "{\"model_name\":\"random_forest\",\"model_version\":\"phase-11.7-11.8/1.0.0\","
                        + "\"feature_schema\":\"api-behavior-window/1.0.0\",\"anomaly_score\":0.1,"
                        + "\"decision_threshold\":0.255,\"anomalous\":true}",
                validResponse(0.9, true).replace("0.255", "0.3")
        }) {
            responseBody.set(response);
            assertThat(client(2000).predict(vector())).isEmpty();
        }
    }

    @Test
    void rejectsRedirectsAndOversizedResponses() {
        AtomicInteger redirectedCalls = new AtomicInteger();
        AtomicReference<Boolean> redirect = new AtomicReference<>(true);
        server.createContext("/predict", exchange -> {
            if (redirect.get()) {
                exchange.getResponseHeaders().add("Location", "/redirected");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
            } else {
                respond(exchange, 200, "x".repeat(17_000));
            }
        });
        server.createContext("/redirected", exchange -> {
            redirectedCalls.incrementAndGet();
            respond(exchange, 200, validResponse(0.9, true));
        });
        assertThat(client(2000).predict(vector())).isEmpty();
        assertThat(redirectedCalls).hasValue(0);

        redirect.set(false);
        assertThat(client(2000).predict(vector())).isEmpty();
    }

    @Test
    void returnsEmptyWhenServiceIsUnavailable() {
        server.stop(0);
        assertThat(client(100).predict(vector())).isEmpty();
    }

    @Test
    void returnsEmptyWhenServiceExceedsResponseTimeout() {
        server.createContext("/predict", exchange -> {
            try {
                Thread.sleep(300);
                respond(exchange, 200, validResponse(0.9, true));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        });

        assertThat(client(50).predict(vector())).isEmpty();
    }

    @Test
    void exposesSafeDefaultConfiguration() {
        MlInferenceProperties properties = new MlInferenceProperties();
        assertThat(properties.isEnabled()).isFalse();
        assertThat(properties.getServiceUrl()).isEqualTo(URI.create("http://127.0.0.1:8765"));
        assertThat(properties.getConnectTimeout()).isEqualTo(java.time.Duration.ofMillis(500));
        assertThat(properties.getResponseTimeout()).isEqualTo(java.time.Duration.ofSeconds(1));
        assertThat(properties.getMaxResponseBytes()).isEqualTo(16 * 1024);
    }

    private MlInferenceClient client(long responseTimeoutMillis) {
        return new MlInferenceClient(MAPPER, properties(responseTimeoutMillis));
    }

    private MlInferenceProperties properties(long responseTimeoutMillis) {
        MlInferenceProperties properties = new MlInferenceProperties();
        properties.setEnabled(true);
        properties.setServiceUrl(URI.create("http://127.0.0.1:" + server.getAddress().getPort()));
        properties.setConnectTimeout(java.time.Duration.ofMillis(500));
        properties.setResponseTimeout(java.time.Duration.ofMillis(responseTimeoutMillis));
        return properties;
    }

    private HttpBehaviorFeatureVector vector() {
        return new HttpBehaviorFeatureVector(
                10, 4, 0.4, 0.1, 0.0, 0.1, 0.2,
                12.0, 30.0, 3.0, 100.0, 10.0);
    }

    private String validResponse(double score, boolean anomalous) {
        return "{\"model_name\":\"random_forest\",\"model_version\":\"phase-11.7-11.8/1.0.0\","
                + "\"feature_schema\":\"api-behavior-window/1.0.0\",\"anomaly_score\":" + score
                + ",\"decision_threshold\":0.255,\"anomalous\":" + anomalous + "}";
    }

    private void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private JsonNode readTree(String body) {
        try {
            return MAPPER.readTree(body);
        } catch (RuntimeException exception) {
            throw new AssertionError(exception);
        }
    }
}
