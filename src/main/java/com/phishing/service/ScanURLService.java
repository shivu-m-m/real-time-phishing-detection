package com.phishing.service;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

import com.phishing.module.URL;

public class ScanURLService {

    private static MLPredictionService mlService;
    private static String loadedModelPath;

    // Existing method - maintains compatibility
    public static URL analyzeURL(String inputURL) {
        return analyzeURL(inputURL, null);
    }

    // New method with ML integration
    public static URL analyzeURL(String inputURL, String modelPath) {

        if (inputURL == null || inputURL.trim().isEmpty()) {

            URL result = new URL("");

            result.setStatus("INVALID URL");

            result.getReasons().add("URL cannot be empty");

            return result;
        }

        URL result = new URL(inputURL.trim());

        String url = inputURL.trim();

        if (!url.matches("(?i)^https?://.*")) {
            url = "https://" + url;
        }

        int score = 0;

        try {

            URI uri = URI.create(url);

            String authority = uri.getRawAuthority();

            // 1. Check @ symbol
            if (authority != null && authority.contains("@")) {

                score += 20;

                result.getReasons().add(
                    "@ symbol detected in URL"
                );
            }

            String host = uri.getHost();

            if (host == null || host.isEmpty()) {

                result.setStatus("INVALID URL");

                result.getReasons().add(
                    "Invalid or missing hostname"
                );

                return result;
            }

            host = host.toLowerCase(Locale.ROOT);

            String fullURL = url.toLowerCase(Locale.ROOT);

            // 2. Check IP address
            String ipPattern =
                "^(\\d{1,3}\\.){3}\\d{1,3}$";

            if (Pattern.matches(ipPattern, host)) {

                String[] parts = host.split("\\.");

                boolean validIP = true;

                for (String part : parts) {

                    int value = Integer.parseInt(part);

                    if (value > 255) {
                        validIP = false;
                        break;
                    }
                }

                if (validIP) {

                    score += 25;

                    result.getReasons().add(
                        "IP address used instead of domain"
                    );
                }
            }

            // 3. Check URL length
            if (url.length() > 75) {

                score += 10;

                result.getReasons().add(
                    "Unusually long URL"
                );
            }

            // 4. Check suspicious keywords
            String[] keywords = {
                "login",
                "verify",
                "update",
                "secure",
                "account",
                "banking",
                "password",
                "signin"
            };

            int keywordCount = 0;

            for (String keyword : keywords) {

                if (fullURL.contains(keyword)) {

                    score += 10;

                    keywordCount++;

                    result.getReasons().add(
                        "Suspicious keyword detected: " + keyword
                    );

                    if (keywordCount == 3) {
                        break;
                    }
                }
            }

            // 5. Check subdomains
            String[] domainParts = host.split("\\.");

            if (domainParts.length > 4) {

                score += 15;

                result.getReasons().add(
                    "Too many subdomains"
                );
            }

            // 6. Check HTTP
            if ("http".equalsIgnoreCase(uri.getScheme())) {

                score += 5;

                result.getReasons().add(
                    "Website uses HTTP instead of HTTPS"
                );
            }

            // 7. Check URL shorteners
            String[] shorteners = {
                "bit.ly",
                "tinyurl.com",
                "t.co",
                "is.gd",
                "cutt.ly"
            };

            for (String domain : shorteners) {

                if (host.equals(domain) ||
                    host.endsWith("." + domain)) {

                    score += 20;

                    result.getReasons().add(
                        "URL shortener detected"
                    );

                    break;
                }
            }

            // 8. Check public tunneling domains
            String[] tunnelDomains = {
                "trycloudflare.com",
                "ngrok-free.app",
                "ngrok.io",
                "serveo.net"
            };

            for (String domain : tunnelDomains) {

                if (host.equals(domain) ||
                    host.endsWith("." + domain)) {

                    score += 30;

                    result.getReasons().add(
                        "Public tunneling service domain detected"
                    );

                    break;
                }
            }

            // --------------------------------
            // MACHINE LEARNING INTEGRATION
            // --------------------------------

            if (modelPath != null && !modelPath.isEmpty()) {

                try {

                    // Load model only once
                    if (mlService == null ||
                        !modelPath.equals(loadedModelPath)) {

                        synchronized (ScanURLService.class) {

                            if (mlService == null ||
                                !modelPath.equals(loadedModelPath)) {

                                mlService =
                                    new MLPredictionService(modelPath);

                                loadedModelPath = modelPath;
                            }
                        }
                    }

                    // Extract URL features
                    FeatureExtractionService featureService =
                        new FeatureExtractionService();

                    double[] features =
                        featureService.extractFeatures(url);

                    // Get ML prediction
                    String prediction =
                        mlService.predict(features);

                    result.getReasons().add(
                        "Experimental Machine Learning Prediction: "
                        + prediction.toUpperCase(Locale.ROOT)
                    );

                } catch (Exception mlException) {

                    result.getReasons().add(
                        "Machine Learning prediction unavailable"
                    );
                }
            }

            // Final rule-based risk score
            result.setRiskScore(Math.min(score, 100));

            // Rule-based classification
            if (result.getRiskScore() >= 60) {

                result.setStatus("PHISHING");

            } else if (result.getRiskScore() >= 30) {

                result.setStatus("SUSPICIOUS");

            } else {

                result.setStatus("LOW RISK");
            }

            if (result.getReasons().isEmpty()) {

                result.getReasons().add(
                    "No suspicious URL characteristics detected"
                );
            }

        } catch (Exception e) {

            result.setStatus("INVALID URL");

            result.setRiskScore(0);

            result.getReasons().add(
                "URL format is not valid"
            );
        }
        System.out.println("========== PHISHING DETECTION ==========");

        System.out.println("Input URL: " + inputURL);

        System.out.println("Risk Score: " + result.getRiskScore());

        System.out.println("Status: " + result.getStatus());

        System.out.println("Reasons: " + result.getReasons());

        System.out.println("========================================");

        return result;
    }
}