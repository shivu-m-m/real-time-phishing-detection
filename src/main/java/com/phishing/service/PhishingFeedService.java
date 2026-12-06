package com.phishing.service;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Cached lookup against OpenPhish's public community URL feed. */
public final class PhishingFeedService {
    private static final String FEED_URL =
            "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
    private static final Duration REFRESH_INTERVAL = Duration.ofHours(12);
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(4))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private static final Object REFRESH_LOCK = new Object();

    private static volatile Set<String> knownUrls = Set.of();
    private static volatile Instant lastRefresh = Instant.EPOCH;

    private PhishingFeedService() {
    }

    public static boolean isListed(String url) {
        refreshIfNeeded();
        String normalized = normalize(url);
        return normalized != null && knownUrls.contains(normalized);
    }

    private static void refreshIfNeeded() {
        if (Instant.now().isBefore(lastRefresh.plus(REFRESH_INTERVAL))) {
            return;
        }

        synchronized (REFRESH_LOCK) {
            if (Instant.now().isBefore(lastRefresh.plus(REFRESH_INTERVAL))) {
                return;
            }

            try {
                HttpRequest request = HttpRequest.newBuilder(URI.create(FEED_URL))
                        .timeout(Duration.ofSeconds(8))
                        .header("User-Agent", "PhishingDetectionSystem/1.0")
                        .GET()
                        .build();
                HttpResponse<String> response = CLIENT.send(
                        request, HttpResponse.BodyHandlers.ofString());

                if (response.statusCode() != 200) {
                    retrySoon();
                    return;
                }

                Set<String> updated = new HashSet<>();
                for (String line : response.body().split("\\R")) {
                    String normalized = normalize(line);
                    if (normalized != null) {
                        updated.add(normalized);
                    }
                }
                knownUrls = Set.copyOf(updated);
                lastRefresh = Instant.now();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                retrySoon();
            } catch (IOException | IllegalArgumentException e) {
                System.err.println("Phishing feed lookup unavailable: " + e.getMessage());
                retrySoon();
            }
        }
    }

    private static void retrySoon() {
        // Keep any previously loaded feed and retry after five minutes.
        lastRefresh = Instant.now().minus(REFRESH_INTERVAL).plus(Duration.ofMinutes(5));
    }

    private static String normalize(String input) {
        if (input == null || input.isBlank()) {
            return null;
        }
        try {
            String candidate = input.trim();
            if (!candidate.matches("(?i)^https?://.*")) {
                candidate = "https://" + candidate;
            }
            URI uri = URI.create(candidate);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return null;
            }

            StringBuilder key = new StringBuilder(host.toLowerCase(Locale.ROOT));
            int port = uri.getPort();
            if (port != -1 && port != 80 && port != 443) {
                key.append(':').append(port);
            }
            String path = uri.getRawPath();
            if (path != null && !path.isEmpty() && !"/".equals(path)) {
                key.append(path.endsWith("/") ? path.substring(0, path.length() - 1) : path);
            }
            if (uri.getRawQuery() != null) {
                key.append('?').append(uri.getRawQuery());
            }
            if (uri.getRawFragment() != null) {
                key.append('#').append(uri.getRawFragment());
            }
            return key.toString();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}