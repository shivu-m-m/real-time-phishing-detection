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

    // Official hostname verified from the organization site; exact match only.
    private static final String[] VERIFIED_EXACT_HOSTS = {
        "infyspringboard.onwingspan.com",
        "www.instagram.com",
        "instagram.com"
    };


    // URL shorteners
    private static final String[] SHORTENERS = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly"
    };

    // Exact hosts reported as confirmed phishing pages.
    private static final String[] KNOWN_PHISHING_HOSTS = {
        "grades-include-valued-supervision.trycloudflare.com",
        "sacrifice-modeling-timber-demo.trycloudflare.com",
        "itself-screensaver-changing-mazda.trycloudflare.com"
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
        // Accept an escaped scheme separator copied from text.
        if (url.regionMatches(true, 0, "https\\://", 0, 9)) {
            url = "https://" + url.substring(9);
        } else if (url.regionMatches(true, 0, "http\\://", 0, 8)) {
            url = "http://" + url.substring(8);
        }

        URL result = new URL(url);

        int score = 0;

        // Add HTTPS if protocol is missing
        if (!url.matches("(?i)^https?://.*")) {
            url = "https://" + url;
        }

        try {

            if (isTrailingAtBrandLure(url)) {
                result.setStatus("SUSPICIOUS");
                result.setRiskScore(55);
                result.getReasons().add(
                        "Brand-impersonation lure before a trailing @; destination host is missing");
                saveScanHistory(result);
                return result;
            }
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

            String rawUserInfo = uri.getRawUserInfo();
            if (!isOfficialBrandHost(host)
                    && (hasBrandImpersonationLure(host)
                        || hasBrandImpersonationLure(rawUserInfo))) {
                score += 40;
                result.getReasons().add(
                        "Brand-impersonation wording used in the hostname or before @");
            }

            for (String knownPhishingHost : KNOWN_PHISHING_HOSTS) {
                if (host.equals(knownPhishingHost)) {
                    result.setStatus("PHISHING");
                    result.setRiskScore(100);
                    result.getReasons().add("Known phishing host (user-reported)");
                    saveScanHistory(result);
                    return result;
                }
            }
            if (PhishingFeedService.isListed(url)) {
                result.setStatus("PHISHING");
                result.setRiskScore(100);
                result.getReasons().add("URL listed in the OpenPhish community feed");
                saveScanHistory(result);
                return result;
            }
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

            for (String verifiedHost : VERIFIED_EXACT_HOSTS) {
                if (host.equals(verifiedHost)) {
                    trustedDomain = true;
                    result.getReasons().add("Verified official host: " + verifiedHost);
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

                    String prediction;
                    double phishingProbability;
                    synchronized (mlService) {
                        prediction = mlService.predict(features);
                        phishingProbability = mlService.getPhishingProbability();
                    }

                    prediction =
                        prediction.toLowerCase(Locale.ROOT).trim();

                    // Random Forest vote fractions are not calibrated probabilities.
                    int rawMlRiskPoints = (int) Math.round(phishingProbability * 40);
                    boolean trustedHostAdjustment = trustedDomain && score < 30;
                    int mlRiskPoints = trustedHostAdjustment
                            ? Math.min(rawMlRiskPoints, 5)
                            : rawMlRiskPoints;
                    score += mlRiskPoints;
                    String mlReason = "Machine Learning estimate: "
                            + prediction.toUpperCase(Locale.ROOT)
                            + " (" + Math.round(phishingProbability * 100)
                            + "% model vote, +" + mlRiskPoints + " risk points";
                    if (trustedHostAdjustment) {
                        mlReason += " after trusted-host adjustment";
                    }
                    result.getReasons().add(mlReason + ")");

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
            // Optional OpenAI assessment uses only the URL string and local signals.
            if (OpenAIAnalysisService.isConfigured()) {
                try {
                    OpenAIAnalysisService.Analysis ai =
                            OpenAIAnalysisService.analyze(url, score, result.getReasons());
                    result.getReasons().add(
                            "AI estimate: " + ai.getClassification()
                            + " (" + ai.getConfidence() + "% confidence)");
                    if (!ai.getExplanation().isEmpty()) {
                        result.getReasons().add("AI explanation: " + ai.getExplanation());
                    }
                    for (String indicator : ai.getIndicators()) {
                        result.getReasons().add("AI indicator: " + indicator);
                    }

                    int combinedScore =
                            OpenAIAnalysisService.combineRiskScore(score, ai);
                    if (combinedScore > score) {
                        result.getReasons().add(
                                "AI prediction raised the combined risk score by "
                                + (combinedScore - score) + " points");
                    } else if (combinedScore < score) {
                        result.getReasons().add(
                                "High-confidence AI prediction lowered weak local risk by "
                                + (score - combinedScore) + " points");
                    }
                    score = combinedScore;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    result.getReasons().add(
                            "AI analysis was interrupted; rules and local ML were used");
                } catch (Exception e) {
                    System.err.println("AI analysis unavailable: " + e.getMessage());
                    result.getReasons().add(
                            "AI analysis unavailable; rules and local ML were used");
                }
            } else {
                result.getReasons().add(
                        "AI analysis is disabled; rules and local ML were used");
            }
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

    private static boolean isTrailingAtBrandLure(String url) {
        int schemeEnd = url.indexOf("://");
        if (schemeEnd < 0) {
            return false;
        }
        int authorityStart = schemeEnd + 3;
        int authorityEnd = url.length();
        for (int i = authorityStart; i < url.length(); i++) {
            char ch = url.charAt(i);
            if (ch == '/' || ch == '?' || ch == '#') {
                authorityEnd = i;
                break;
            }
        }
        return authorityEnd > authorityStart
                && url.charAt(authorityEnd - 1) == '@'
                && hasBrandImpersonationLure(
                        url.substring(authorityStart, authorityEnd - 1));
    }

    private static boolean hasBrandImpersonationLure(String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        String text = value.toLowerCase(Locale.ROOT);
        String[] brands = {
            "facebook", "instagram", "whatsapp", "paypal", "google",
            "microsoft", "apple", "amazon", "netflix", "discord",
            "steam", "tiktok", "telegram"
        };
        String[] lures = {
            "verified", "verify", "badge", "free", "gift", "reward",
            "claim", "login", "signin", "account", "password", "unlock",
            "suspended", "support", "confirm", "security"
        };
        boolean brandFound = false;
        int lureCount = 0;
        for (String brand : brands) {
            if (text.contains(brand)) {
                brandFound = true;
                break;
            }
        }
        for (String lure : lures) {
            if (text.contains(lure)) {
                lureCount++;
            }
        }
        return brandFound && lureCount >= 2;
    }

    private static boolean isOfficialBrandHost(String host) {
        String[] officialDomains = {
            "facebook.com", "instagram.com", "whatsapp.com", "paypal.com",
            "google.com", "microsoft.com", "apple.com", "amazon.com",
            "netflix.com", "discord.com", "steampowered.com", "tiktok.com",
            "telegram.org"
        };
        for (String domain : officialDomains) {
            if (host.equals(domain) || host.endsWith("." + domain)) {
                return true;
            }
        }
        return false;
    }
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
