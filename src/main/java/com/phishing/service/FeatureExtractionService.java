package com.phishing.service;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

public class FeatureExtractionService {

    private static final String[] SUSPICIOUS_KEYWORDS = {
        "login", "verify", "update", "secure",
        "account", "banking", "password", "confirm",
        "signin", "wallet", "paypal"
    };

    public double[] extractFeatures(String inputURL) {

        if (inputURL == null || inputURL.trim().isEmpty()) {
            throw new IllegalArgumentException("URL cannot be empty");
        }

        String url = inputURL.trim();

        if (!url.matches("(?i)^https?://.*")) {
            url = "https://" + url;
        }

        URI uri;

        try {
            uri = new URI(url);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid URL");
        }

        String host = uri.getHost();

        if (host == null || host.isEmpty()) {
            throw new IllegalArgumentException("Invalid URL host");
        }

        host = host.toLowerCase(Locale.ROOT);

        String normalizedURL = url.toLowerCase(Locale.ROOT);

        // Remove www for hostname-based features
        if (host.startsWith("www.")) {
            host = host.substring(4);
        }

        // Feature 1: URL Length
        double urlLength = normalizedURL.length();

        // Feature 2: Hostname Dot Count
        double dotCount = count(host, ".");

        // Feature 3: Hostname Hyphen Count
        double hyphenCount = count(host, "-");

        // Feature 4: Digit Count in hostname
        double digitCount = 0;

        for (char ch : host.toCharArray()) {
            if (Character.isDigit(ch)) {
                digitCount++;
            }
        }

        // Feature 5: HTTPS
        double hasHttps =
                "https".equalsIgnoreCase(uri.getScheme()) ? 1 : 0;

        // Feature 6: IP Address
        double hasIP = isIPAddress(host) ? 1 : 0;

        // Feature 7: Suspicious Keyword Count
        double suspiciousKeywordCount = 0;

        for (String keyword : SUSPICIOUS_KEYWORDS) {
            if (normalizedURL.contains(keyword)) {
                suspiciousKeywordCount++;
            }
        }

        // Feature 8: Subdomain Count
        String[] parts = host.split("\\.");

        double subdomainCount =
                Math.max(0, parts.length - 2);

        double[] features = {
            urlLength,
            dotCount,
            hyphenCount,
            digitCount,
            hasHttps,
            hasIP,
            suspiciousKeywordCount,
            subdomainCount
        };

        System.out.println("Normalized URL: " + normalizedURL);

        System.out.println(
            "Extracted Features: "
            + java.util.Arrays.toString(features)
        );

        return features;
    }

    private int count(String text, String search) {

        int count = 0;
        int index = 0;

        while ((index = text.indexOf(search, index)) != -1) {

            count++;

            index += search.length();
        }

        return count;
    }

    private boolean isIPAddress(String host) {

        String ipPattern = "^(\\d{1,3}\\.){3}\\d{1,3}$";

        if (!Pattern.matches(ipPattern, host)) {
            return false;
        }

        String[] parts = host.split("\\.");

        for (String part : parts) {

            int value = Integer.parseInt(part);

            if (value > 255) {
                return false;
            }
        }

        return true;
    }
}