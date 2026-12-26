package com.example.encryptMsg.service.telemetry;

import com.example.encryptMsg.repository.TelemetryRepo;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.regex.Pattern;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class TelemetryCalculationService {

    private static final long WINDOW_MS = 60_000L;
    private static final long EVICTION_MS = 300_000L; // 5 min idle eviction
    private static final int MAX_EVENTS_PER_IP = 200;
    private static final int MAX_ENTROPY_CHARS = 4096;
    private final TelemetryRepo telemetryRepo;

    private static final Set<String> VALID_EXACT_PATHS = Set.of(
            "/api/accounts/create",
            "/api/accounts/delete",
            "/api/messages/create",
            "/api/messages/search",
            "/api/messages/delete",
            "/api/tasks/submit"
    );

    private static final List<Pattern> VALID_PATH_PATTERNS = List.of(
            Pattern.compile("^/api/tasks/[A-Za-z0-9_-]+/status$")
    );

    // assuming that legitimate users will never visit the paths below
    private static final Set<String> HONEYPOT_PATHS = Set.of(
            "/api/admin-hidden",
            "/wp-login.php",
            "/.env",
            "/phpmyadmin"
    );

    // JSON field names containing high-entropy streams
    private static final Set<String> EXCLUDED_FIELDS = Set.of(
            "ciphertext"
    );

    private final ObjectMapper objectMapper;
    private final ConcurrentHashMap<String, ClientWindow> windows = new ConcurrentHashMap<>();

    public TelemetryCalculationService(TelemetryRepo telemetryRepo, ObjectMapper objectMapper) {
        this.telemetryRepo = telemetryRepo;
        this.objectMapper = objectMapper;
    }

    public TelemetrySnapshot recordAndCalculate(
            String clientIp,
            String path,
            String queryString,
            String rawBody) {

        long now = System.currentTimeMillis();
        boolean isInvalidPath = !isKnownValidPath(path);
        boolean isHoneypotHit = HONEYPOT_PATHS.contains(path.toLowerCase(Locale.ROOT));

        ClientWindow window = windows.computeIfAbsent(clientIp, k -> new ClientWindow());

        double requestRate;
        double timeVariance;
        double invalidPathRatio;

        synchronized (window) {
            window.lastSeenMs = now;
            window.events.addLast(new RequestEvent(now, isInvalidPath));

            // Evict events outside the 60-second sliding window
            long cutoff = now - WINDOW_MS;
            while (!window.events.isEmpty() && window.events.peekFirst().timestampMs < cutoff) {
                window.events.removeFirst();
            }
            while (window.events.size() > MAX_EVENTS_PER_IP) {
                window.events.removeFirst();
            }

            int count = window.events.size();
            long invalidCount = window.events.stream().filter(e -> e.invalidPath).count();
            invalidPathRatio = (double) invalidCount / count;

            if (count == 1) {
                requestRate = 1.0 / (WINDOW_MS / 1000.0);
            } else {
                long firstTs = window.events.peekFirst().timestampMs;
                long lastTs = window.events.peekLast().timestampMs;
                double spanSeconds = Math.max(1.0, (lastTs - firstTs) / 1000.0);
                requestRate = count / spanSeconds;
            }

            timeVariance = calculateTimeVariance(window.events);
        }

        double payloadEntropy = calculatePayloadEntropy(queryString, rawBody);

        return new TelemetrySnapshot(
                requestRate,
                timeVariance,
                invalidPathRatio,
                payloadEntropy,
                isHoneypotHit
        );
    }

    private boolean isKnownValidPath(String path) {
        if (path == null || path.isBlank()) {
            return false;
        }
        String normalized = path.length() > 1 && path.endsWith("/")
                ? path.substring(0, path.length() - 1)
                : path;

        if (VALID_EXACT_PATHS.contains(normalized)) {
            return true;
        }
        for (Pattern pattern : VALID_PATH_PATTERNS) {
            if (pattern.matcher(normalized).matches()) {
                return true;
            }
        }
        return false;
    }

    private double calculateTimeVariance(Deque<RequestEvent> events) {
        if (events.size() < 3) {
            // Neutral default until at least 2 inter-arrival intervals exist
            return 1.0;
        }

        List<Double> intervals = new ArrayList<>(events.size() - 1);
        Long prevTs = null;
        for (RequestEvent event : events) {
            if (prevTs != null) {
                intervals.add((event.timestampMs - prevTs) / 1000.0);
            }
            prevTs = event.timestampMs;
        }

        double mean = intervals.stream().mapToDouble(Double::doubleValue).average().orElse(0.0);
        double sumSq = 0.0;
        for (double dt : intervals) {
            double diff = dt - mean;
            sumSq += diff * diff;
        }
        return sumSq / intervals.size();
    }

    private double calculatePayloadEntropy(String queryString, String rawBody) {
        StringBuilder sample = new StringBuilder();

        if (queryString != null && !queryString.isBlank()) {
            sample.append(queryString);
        }

        if (rawBody != null && !rawBody.isBlank()) {
            String scrubbed = stripEncryptedJsonFields(rawBody);
            if (!scrubbed.isBlank() && !scrubbed.equals("{}") && !scrubbed.equals("[]")) {
                sample.append(scrubbed);
            }
        }

        if (sample.isEmpty()) {
            return 0.0;
        }

        String text = sample.length() > MAX_ENTROPY_CHARS
                ? sample.substring(0, MAX_ENTROPY_CHARS)
                : sample.toString();

        return shannonEntropy(text);
    }

    private String stripEncryptedJsonFields(String rawBody) {
        try {
            JsonNode root = objectMapper.readTree(rawBody);
            pruneExcludedFields(root);
            return objectMapper.writeValueAsString(root);
        } catch (Exception e) {
            // Non-JSON body (e.g., raw fuzzing/exploit strings): score as-is
            return rawBody;
        }
    }

    private void pruneExcludedFields(JsonNode node) {
        if (node instanceof ObjectNode objectNode) {
            List<String> keysToRemove = new ArrayList<>();
            for (Map.Entry<String, JsonNode> entry : objectNode.properties()) {
                if (EXCLUDED_FIELDS.contains(entry.getKey().toLowerCase(Locale.ROOT))) {
                    keysToRemove.add(entry.getKey());
                } else {
                    pruneExcludedFields(entry.getValue());
                }
            }
            keysToRemove.forEach(objectNode::remove);
        } else if (node instanceof ArrayNode arrayNode) {
            for (JsonNode item : arrayNode) {
                pruneExcludedFields(item);
            }
        }
    }

    private double shannonEntropy(String input) {
        Map<Character, Integer> freq = new HashMap<>();
        int length = input.length();
        for (int i = 0; i < length; i++) {
            freq.merge(input.charAt(i), 1, Integer::sum);
        }

        double entropy = 0.0;
        for (int count : freq.values()) {
            double p = (double) count / length;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }

    // Prevents unbounded memory growth under IP-spoofed traffic
    @Scheduled(fixedRate = 60_000L)
    public void evictStaleWindows() {
        long cutoff = System.currentTimeMillis() - EVICTION_MS;
        windows.entrySet().removeIf(entry -> entry.getValue().lastSeenMs < cutoff);
    }
    @Scheduled(fixedRate = 300_000L) // every 5 minutes
    public void promoteCleanHumanRows() {
        telemetryRepo.labelVerifiedHumanSessions();
    }

    private static class ClientWindow {
        final Deque<RequestEvent> events = new ArrayDeque<>();
        volatile long lastSeenMs = System.currentTimeMillis();
    }

    private record RequestEvent(long timestampMs, boolean invalidPath) {}

    public record TelemetrySnapshot(
            double requestRate,
            double timeVariance,
            double invalidPathRatio,
            double payloadEntropy,
            boolean honeypotHit) {}
}