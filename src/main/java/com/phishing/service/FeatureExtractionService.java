package com.phishing.service;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

public class FeatureExtractionService {

    private static final String[] SUSPICIOUS_KEYWORDS = {
        "login",
        "verify",
        "update",
        "secure",
        "account",
        "banking",
        "password",
        "confirm",
        "signin",
        "wallet",
        "paypal"
    };

    public double[] extractFeatures(String inputURL) {

        if (inputURL == null || inputURL.trim().isEmpty()) {
            throw new IllegalArgumentException("URL cannot be empty");
        }

        String url = inputURL.trim();

        // Add HTTPS if protocol is missing
        if (!url.matches("(?i)^https?://.*")) {
            url = "https://" + url;
        }

        url = url.toLowerCase(Locale.ROOT);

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

        // Feature 1: URL Length
        double urlLength = url.length();

        // Feature 2: Dot Count
        double dotCount = count(url, ".");

        // Feature 3: Hyphen Count
        double hyphenCount = count(url, "-");

        // Feature 4: Digit Count
        double digitCount = 0;

        for (char ch : url.toCharArray()) {
            if (Character.isDigit(ch)) {
                digitCount++;
            }
        }

        // Feature 5: HTTPS
        double hasHttps =
                "https".equalsIgnoreCase(uri.getScheme()) ? 1 : 0;

        // Feature 6: IP Address
        double hasIP = isIPAddress(host) ? 1 : 0;

        // Feature 7: Suspicious Keyword Occurrences
        double suspiciousKeywordCount = 0;

        for (String keyword : SUSPICIOUS_KEYWORDS) {
            suspiciousKeywordCount += count(url, keyword);
        }

        // Feature 8: Subdomain Count
        String[] parts = host.split("\\.");

        double subdomainCount =
                Math.max(0, parts.length - 2);

        // Return all 8 extracted features
        return new double[] {
            urlLength,
            dotCount,
            hyphenCount,
            digitCount,
            hasHttps,
            hasIP,
            suspiciousKeywordCount,
            subdomainCount
        };
    }

    // Count occurrences of a string
    private int count(String text, String search) {

        int count = 0;
        int index = 0;

        while ((index = text.indexOf(search, index)) != -1) {
            count++;
            index += search.length();
        }

        return count;
    }

    // Check whether the host is an IPv4 address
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