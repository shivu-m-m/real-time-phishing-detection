package com.phishing.service;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

import com.phishing.module.URL;
import com.phishing.dao.HistoryDAO;

public class ScanURLService {

    private static MLPredictionService mlService;
    private static String loadedModelPath;

    // Trusted domains: additional signal only, not an automatic SAFE bypass
    private static final String[] TRUSTED_DOMAINS = {
        "google.com",
        "geeksforgeeks.org",
        "github.com",
        "amazon.com",
        "microsoft.com",
        "wikipedia.org",
        "oracle.com",
        "stackoverflow.com",
        "w3schools.com",
        "openai.com"
    };

    // URL shorteners
    private static final String[] SHORTENERS = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly"
    };

    // Public tunneling domains
    private static final String[] TUNNEL_DOMAINS = {
        "trycloudflare.com",
        "ngrok-free.app",
        "ngrok.io",
        "serveo.net"
    };

    // Existing method
    public static URL analyzeURL(String inputURL) {
        return analyzeURL(inputURL, null);
    }

    // Main scanning method
    public static URL analyzeURL(String inputURL, String modelPath) {

        if (inputURL == null || inputURL.trim().isEmpty()) {

            URL result = new URL("");

            result.setStatus("INVALID URL");
            result.setRiskScore(0);

            result.getReasons().add("URL cannot be empty");

            saveScanHistory(result);

            return result;
        }

        String url = inputURL.trim();

        URL result = new URL(url);

        int score = 0;

        // Add HTTPS if protocol is missing
        if (!url.matches("(?i)^https?://.*")) {
            url = "https://" + url;
        }

        try {

            URI uri = new URI(url);

            String authority = uri.getRawAuthority();

            // --------------------------------
            // 1. Check @ symbol
            // --------------------------------

            if (authority != null && authority.contains("@")) {

                score += 20;

                result.getReasons().add(
                    "@ symbol detected in URL"
                );
            }

            // --------------------------------
            // 2. Extract hostname
            // --------------------------------

            String host = uri.getHost();

            if (host == null || host.isEmpty()) {

                result.setStatus("INVALID URL");
                result.setRiskScore(0);

                result.getReasons().add(
                    "Invalid or missing hostname"
                );

                saveScanHistory(result);

                return result;
            }

            host = host.toLowerCase(Locale.ROOT);

            String fullURL = url.toLowerCase(Locale.ROOT);

            // --------------------------------
            // 3. Trusted domain identification
            // --------------------------------

            boolean trustedDomain = false;

            for (String domain : TRUSTED_DOMAINS) {

                if (host.equals(domain) ||
                    host.endsWith("." + domain)) {

                    trustedDomain = true;

                    result.getReasons().add(
                        "Recognized legitimate domain: " + domain
                    );

                    break;
                }
            }

            // --------------------------------
            // 4. Check IP address
            // --------------------------------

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

            // --------------------------------
            // 5. URL length detection
            // --------------------------------

            if (url.length() > 200) {

                score += 5;

                result.getReasons().add(
                    "Extremely long URL - requires further inspection"
                );
            }

            // --------------------------------
            // 6. Suspicious keyword detection
            // --------------------------------

            String[] keywords = {
                "login",
                "verify",
                "update",
                "secure",
                "account",
                "banking",
                "password",
                "signin",
                "wallet",
                "paypal",
                "confirm"
            };

            int keywordCount = 0;

            for (String keyword : keywords) {

                if (fullURL.contains(keyword)) {

                    keywordCount++;

                    result.getReasons().add(
                        "Suspicious keyword detected: " + keyword
                    );

                    if (keywordCount == 3) {
                        break;
                    }
                }
            }

            score += keywordCount * 5;

            // --------------------------------
            // 7. Subdomain detection
            // --------------------------------

            String[] domainParts = host.split("\\.");

            if (domainParts.length > 4) {

                score += 15;

                result.getReasons().add(
                    "Too many subdomains"
                );
            }

            // --------------------------------
            // 8. HTTP detection
            // --------------------------------

            if ("http".equalsIgnoreCase(uri.getScheme())) {

                score += 5;

                result.getReasons().add(
                    "Website uses HTTP instead of HTTPS"
                );
            }

            // --------------------------------
            // 9. URL shortener detection
            // --------------------------------

            for (String domain : SHORTENERS) {

                if (host.equals(domain) ||
                    host.endsWith("." + domain)) {

                    score += 20;

                    result.getReasons().add(
                        "URL shortener detected"
                    );

                    break;
                }
            }

            // --------------------------------
            // 10. Public tunneling detection
            // --------------------------------

            for (String domain : TUNNEL_DOMAINS) {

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
            // 11. Machine Learning Integration
            // --------------------------------

            if (modelPath != null &&
                !modelPath.trim().isEmpty()) {

                try {

                    synchronized (ScanURLService.class) {

                        if (mlService == null ||
                            !modelPath.equals(loadedModelPath)) {

                            mlService =
                                new MLPredictionService(modelPath);

                            loadedModelPath = modelPath;
                        }
                    }

                    FeatureExtractionService featureService =
                        new FeatureExtractionService();

                    double[] features =
                        featureService.extractFeatures(url);

                    String prediction =
                        mlService.predict(features);

                    prediction =
                        prediction.toLowerCase(Locale.ROOT).trim();

                    if (prediction.equals("phishing")) {

                        score += 20;

                        result.getReasons().add(
                            "Machine Learning Prediction: PHISHING"
                        );

                    } else if (prediction.equals("legitimate")) {

                        result.getReasons().add(
                            "Machine Learning Prediction: LEGITIMATE"
                        );

                    } else {

                        result.getReasons().add(
                            "Unknown Machine Learning prediction: "
                            + prediction
                        );
                    }

                } catch (Exception mlException) {

                    System.err.println(
                        "ML Error: " + mlException.getMessage()
                    );

                    result.getReasons().add(
                        "Machine Learning prediction unavailable"
                    );
                }
            }

            // --------------------------------
            // 12. Trusted domain consideration
            // --------------------------------

            if (trustedDomain) {

                // Do not allow a trusted-domain match to hide
                // strong suspicious indicators.

                score = Math.max(0, score - 5);
            }

            // --------------------------------
            // 13. Final risk calculation
            // --------------------------------

            int finalScore = Math.min(score, 100);

            result.setRiskScore(finalScore);

            // --------------------------------
            // 14. Final classification
            // --------------------------------

            if (finalScore >= 60) {

                result.setStatus("PHISHING");

            } else if (finalScore >= 30) {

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

            System.err.println(
                "URL Analysis Error: " + e.getMessage()
            );
        }

        // --------------------------------
        // 15. Save scan history into MySQL
        // --------------------------------

        saveScanHistory(result);

        return result;
    }

    // --------------------------------
    // SAVE SCAN HISTORY
    // --------------------------------

    private static void saveScanHistory(URL result) {

        try {

            HistoryDAO historyDAO = new HistoryDAO();

            String reasons = String.join(
                ", ",
                result.getReasons()
            );

            historyDAO.insertScanResult(
                result.getUrl(),
                result.getStatus(),
                result.getRiskScore(),
                reasons
            );

        } catch (Exception e) {

            System.err.println(
                "Database History Error: " + e.getMessage()
            );
        }
    }
}