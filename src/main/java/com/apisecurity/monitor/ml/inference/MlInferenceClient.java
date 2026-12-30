package com.apisecurity.monitor.ml.inference;

import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureSchema;
import com.apisecurity.monitor.ml.feature.HttpBehaviorFeatureVector;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

@Component
public class MlInferenceClient {

    public static final String MODEL_NAME = "random_forest";
    public static final String MODEL_VERSION = "phase-11.7-11.8/1.0.0";
    public static final double FROZEN_DECISION_THRESHOLD = 0.255;

    private static final Logger LOGGER = LoggerFactory.getLogger(MlInferenceClient.class);
    private static final String PREDICT_PATH = "/predict";
    private static final Set<String> REQUEST_FIELDS = Set.of(
            "feature_schema",
            "request_count",
            "unique_path_count",
            "unique_path_ratio",
            "client_error_ratio",
            "server_error_ratio",
            "not_found_ratio",
            "post_ratio",
            "mean_duration_ms",
            "max_duration_ms",
            "std_duration_ms",
            "mean_interarrival_ms",
            "std_interarrival_ms"
    );
    private static final Set<String> RESPONSE_FIELDS = Set.of(
            "model_name",
            "model_version",
            "feature_schema",
            "anomaly_score",
            "decision_threshold",
            "anomalous"
    );

    private final ObjectMapper objectMapper;
    private final MlInferenceProperties properties;
    private final RestTemplate restTemplate;
    private final URI predictUri;

    @Autowired
    public MlInferenceClient(ObjectMapper objectMapper, MlInferenceProperties properties) {
        this(objectMapper, properties, createRestTemplate(properties));
    }

    MlInferenceClient(ObjectMapper objectMapper, MlInferenceProperties properties, RestTemplate restTemplate) {
        this.objectMapper = Objects.requireNonNull(objectMapper, "Object mapper must not be null");
        this.properties = Objects.requireNonNull(properties, "ML inference properties must not be null");
        this.restTemplate = Objects.requireNonNull(restTemplate, "Rest template must not be null");
        URI serviceUri = MlInferenceProperties.requireLoopbackServiceUrl(properties.getServiceUrl());
        this.predictUri = serviceUri.resolve(PREDICT_PATH);
    }

    /**
     * Returns an empty result when ML inference is disabled or unavailable. An empty result is not a prediction.
     */
    public Optional<MlInferencePrediction> predict(HttpBehaviorFeatureVector vector) {
        Objects.requireNonNull(vector, "Feature vector must not be null");
        if (!properties.isEnabled()) {
            return Optional.empty();
        }

        try {
            byte[] requestBody = objectMapper.writeValueAsBytes(toRequest(vector));
            return Optional.ofNullable(restTemplate.execute(
                    predictUri,
                    HttpMethod.POST,
                    request -> {
                        HttpHeaders headers = request.getHeaders();
                        headers.setContentType(MediaType.APPLICATION_JSON);
                        headers.setAccept(java.util.List.of(MediaType.APPLICATION_JSON));
                        headers.setContentLength(requestBody.length);
                        request.getBody().write(requestBody);
                    },
                    response -> {
                        if (response.getStatusCode().value() != 200) {
                            throw new MlInferenceFailure("unexpected inference HTTP status");
                        }
                        MediaType responseType = response.getHeaders().getContentType();
                        if (responseType == null || !MediaType.APPLICATION_JSON.isCompatibleWith(responseType)) {
                            throw new MlInferenceFailure("inference response content type is not JSON");
                        }
                        byte[] responseBody = readBounded(response.getBody(), properties.getMaxResponseBytes());
                        return parseResponse(responseBody);
                    }
            ));
        } catch (RuntimeException exception) {
            LOGGER.warn("ML inference unavailable; rule-based monitoring remains active ({})",
                    failureCategory(exception));
            return Optional.empty();
        }
    }

    static Map<String, Object> toRequest(HttpBehaviorFeatureVector vector) {
        Objects.requireNonNull(vector, "Feature vector must not be null");
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("feature_schema", vector.schemaId());
        request.put("request_count", vector.requestCount());
        request.put("unique_path_count", vector.uniquePathCount());
        request.put("unique_path_ratio", vector.uniquePathRatio());
        request.put("client_error_ratio", vector.clientErrorRatio());
        request.put("server_error_ratio", vector.serverErrorRatio());
        request.put("not_found_ratio", vector.notFoundRatio());
        request.put("post_ratio", vector.postRatio());
        request.put("mean_duration_ms", vector.meanDurationMs());
        request.put("max_duration_ms", vector.maxDurationMs());
        request.put("std_duration_ms", vector.stdDurationMs());
        request.put("mean_interarrival_ms", vector.meanInterarrivalMs());
        request.put("std_interarrival_ms", vector.stdInterarrivalMs());
        if (!request.keySet().equals(REQUEST_FIELDS)) {
            throw new IllegalStateException("ML inference request does not match the canonical feature contract");
        }
        return request;
    }

    private MlInferencePrediction parseResponse(byte[] responseBody) {
        final JsonNode root;
        try {
            root = objectMapper.readTree(responseBody);
        } catch (RuntimeException exception) {
            throw new MlInferenceFailure("malformed inference response", exception);
        }
        if (root == null || !root.isObject() || !hasExactFields(root, RESPONSE_FIELDS)) {
            throw new MlInferenceFailure("inference response schema mismatch");
        }

        String modelName = requireText(root, "model_name");
        String modelVersion = requireText(root, "model_version");
        String featureSchema = requireText(root, "feature_schema");
        double anomalyScore = requireFiniteNumber(root, "anomaly_score");
        double decisionThreshold = requireFiniteNumber(root, "decision_threshold");
        JsonNode anomalousNode = root.get("anomalous");
        if (!anomalousNode.isBoolean()) {
            throw new MlInferenceFailure("inference response anomalous field is invalid");
        }

        if (!MODEL_NAME.equals(modelName)
                || !MODEL_VERSION.equals(modelVersion)
                || !HttpBehaviorFeatureSchema.ID.equals(featureSchema)
                || Double.compare(FROZEN_DECISION_THRESHOLD, decisionThreshold) != 0) {
            throw new MlInferenceFailure("inference response trusted-model identity mismatch");
        }
        try {
            return new MlInferencePrediction(
                    modelName,
                    modelVersion,
                    featureSchema,
                    anomalyScore,
                    decisionThreshold,
                    anomalousNode.booleanValue()
            );
        } catch (IllegalArgumentException exception) {
            throw new MlInferenceFailure("inference response values are invalid", exception);
        }
    }

    private static boolean hasExactFields(JsonNode root, Set<String> expectedFields) {
        return root.propertyNames().size() == expectedFields.size()
                && root.propertyNames().stream().allMatch(expectedFields::contains);
    }

    private static String requireText(JsonNode root, String field) {
        JsonNode value = root.get(field);
        if (value == null || !value.isTextual() || value.textValue().isBlank()) {
            throw new MlInferenceFailure("inference response " + field + " field is invalid");
        }
        return value.textValue();
    }

    private static double requireFiniteNumber(JsonNode root, String field) {
        JsonNode value = root.get(field);
        if (value == null || !value.isNumber()) {
            throw new MlInferenceFailure("inference response " + field + " field is invalid");
        }
        double number = value.doubleValue();
        if (!Double.isFinite(number)) {
            throw new MlInferenceFailure("inference response " + field + " field is non-finite");
        }
        return number;
    }

    private static byte[] readBounded(InputStream inputStream, int maximumBytes) {
        try (InputStream input = inputStream; ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int total = 0;
            int read;
            while ((read = input.read(buffer)) != -1) {
                if (read > maximumBytes - total) {
                    throw new MlInferenceFailure("inference response exceeds the configured size limit");
                }
                output.write(buffer, 0, read);
                total += read;
            }
            return output.toByteArray();
        } catch (IOException exception) {
            throw new MlInferenceFailure("could not read inference response", exception);
        }
    }

    private static RestTemplate createRestTemplate(MlInferenceProperties properties) {
        Objects.requireNonNull(properties, "ML inference properties must not be null");
        MlInferenceProperties.requireLoopbackServiceUrl(properties.getServiceUrl());
        SimpleClientHttpRequestFactory requestFactory = new NoRedirectRequestFactory();
        requestFactory.setConnectTimeout(toMillis(properties.getConnectTimeout(), "connect timeout"));
        requestFactory.setReadTimeout(toMillis(properties.getResponseTimeout(), "response timeout"));
        return new RestTemplate(requestFactory);
    }

    private static int toMillis(java.time.Duration duration, String name) {
        try {
            return Math.toIntExact(duration.toMillis());
        } catch (ArithmeticException exception) {
            throw new IllegalArgumentException(name + " is outside the supported range", exception);
        }
    }

    private static String failureCategory(RuntimeException exception) {
        if (exception instanceof MlInferenceFailure) {
            return "invalid or untrusted response";
        }
        if (hasCause(exception, java.net.SocketTimeoutException.class)) {
            return "timeout";
        }
        return "service unavailable or request failure";
    }

    private static boolean hasCause(Throwable failure, Class<? extends Throwable> type) {
        Throwable current = failure;
        while (current != null) {
            if (type.isInstance(current)) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private static final class NoRedirectRequestFactory extends SimpleClientHttpRequestFactory {

        @Override
        protected void prepareConnection(HttpURLConnection connection, String httpMethod) throws IOException {
            super.prepareConnection(connection, httpMethod);
            connection.setInstanceFollowRedirects(false);
        }
    }

    static final class MlInferenceFailure extends RuntimeException {

        private MlInferenceFailure(String message) {
            super(message);
        }

        private MlInferenceFailure(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
