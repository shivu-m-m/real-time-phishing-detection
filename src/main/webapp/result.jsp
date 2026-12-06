<%@ page language="java" contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ page import="com.phishing.module.URL" %>
<%@ page import="java.util.List" %>
<%@ page import="java.net.URI" %>

<%!
    public String escapeHTML(String value) {
        if (value == null) return "";
        return value.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    public String hostFromUrl(String value) {
        if (value == null || value.isBlank()) return "Unknown";
        try {
            String candidate = value.matches("(?i)^https?://.*") ? value : "https://" + value;
            String host = URI.create(candidate).getHost();
            return host == null ? "Unknown" : host;
        } catch (IllegalArgumentException e) {
            return "Unknown";
        }
    }
%>

<%
    URL scanResult = (URL) request.getAttribute("scanResult");
    String status = scanResult == null || scanResult.getStatus() == null ? "UNKNOWN" : scanResult.getStatus();
    int riskScore = scanResult == null ? 0 : Math.max(0, Math.min(100, scanResult.getRiskScore()));
    String riskLabel = "LOW RISK".equalsIgnoreCase(status) ? "Low" :
            ("SUSPICIOUS".equalsIgnoreCase(status) ? "Suspicious" :
            ("PHISHING".equalsIgnoreCase(status) ? "High" : status));
    String statusClass = "LOW RISK".equalsIgnoreCase(status) ? "good" :
            ("SUSPICIOUS".equalsIgnoreCase(status) ? "warn" :
            ("PHISHING".equalsIgnoreCase(status) ? "bad" : "neutral"));
    String scannedUrl = scanResult == null ? "" : scanResult.getUrl();
    String domain = hostFromUrl(scannedUrl);
    String mlSummary = "Not available";
    String aiSummary = "Not available";
    String aiExplanation = "No AI explanation was returned.";
    boolean feedMatch = false;
    boolean verifiedHost = false;
    List<String> reasons = scanResult == null ? null : scanResult.getReasons();
    if (reasons != null) {
        for (String reason : reasons) {
            if (reason == null) continue;
            if (reason.startsWith("Machine Learning estimate:")) mlSummary = reason.substring("Machine Learning estimate:".length()).trim();
            if (reason.startsWith("AI estimate:")) aiSummary = reason.substring("AI estimate:".length()).trim();
            if (reason.startsWith("AI explanation:")) aiExplanation = reason.substring("AI explanation:".length()).trim();
            if (reason.contains("OpenPhish community feed") || reason.contains("Known phishing host")) feedMatch = true;
            if (reason.startsWith("Verified official host:") || reason.startsWith("Recognized legitimate domain:")) verifiedHost = true;
        }
    }
%>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>URL Intelligence Results</title>
<style>
:root{color-scheme:dark;--bg:#061b28;--panel:#092333;--panel2:#0c2a3c;--line:#18394b;--text:#f1f7fb;--muted:#7795a9;--cyan:#18c8e9;--blue:#1597d4;--green:#00c58a;--amber:#f2ad36;--red:#ff5268}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 55% 0,#10354a 0,#071e2c 58%,#061722 100%);color:var(--text);font-family:Arial,Helvetica,sans-serif;min-height:100vh}.page{max-width:1180px;margin:0 auto;padding:24px 18px 40px}.top-rule{height:1px;background:#214354;margin:0 0 19px}.lookup-title{font-size:20px;margin:0 0 12px;font-weight:700}.tabs{display:flex;align-items:center;gap:0;margin-bottom:12px}.tab{padding:11px 14px;background:#071a27;color:#b8cbd7;border:1px solid #254454;font-size:13px}.tab:first-child{border-radius:8px 0 0 8px}.tab:last-child{border-radius:0 8px 8px 0}.tab.active{color:#00d99c;border-color:#007f68;background:#06271f}.tab.disabled{opacity:.72}.tab-hint{font-size:13px;color:#b1c3ce;margin-left:13px}.search-form{display:flex;gap:8px;margin-bottom:24px}.search-form input{flex:1;min-width:0;background:#061925;border:1px solid #284858;color:#6bd6ff;padding:11px 14px;border-radius:7px;font-size:14px;outline:none}.search-form input:focus{border-color:var(--cyan)}.search-form button{border:0;border-radius:7px;background:#078dca;color:#fff;font-weight:bold;padding:0 16px;cursor:pointer}.search-form button:hover{background:#0879aa}.results-title{font-size:20px;margin:0 0 14px;overflow-wrap:anywhere}.results-title span{color:#67cfff}.cards{display:grid;grid-template-columns:repeat(3,minmax(0,1fr)) minmax(190px,1.05fr);gap:13px}.card{min-height:218px;background:linear-gradient(155deg,#0b293a,#071e2c);border:1px solid #183a4d;border-radius:11px;padding:15px 14px;box-shadow:0 8px 22px #0002}.card-head{display:flex;align-items:center;gap:9px;min-height:38px;margin-bottom:16px}.card-icon{font-size:19px;color:var(--cyan)}.card-title{font-size:13px;font-weight:700;line-height:1.25}.vendor{margin-left:auto;color:#607d91;font-size:11px}.metric{display:flex;justify-content:space-between;align-items:center;gap:8px;margin:11px 0;color:var(--muted);font-size:12px}.metric strong{color:#f1f7fb;text-align:right;font-size:12px;overflow-wrap:anywhere}.pill{padding:4px 9px;border-radius:6px;border:1px solid #285069;background:#112f42;color:#b9d0df;white-space:nowrap}.pill.good{color:#00dfa5;border-color:#006b58;background:#063025}.pill.warn{color:#ffc45b}.pill.bad{color:#ff7d8c;border-color:#653444;background:#321b28}.category{display:block;margin-top:7px;border-radius:5px;padding:7px 8px;background:#112f62;border:1px solid #284c80;font-size:12px;color:#cfe5ff;overflow-wrap:anywhere}.summary{color:#bdd0db;font-size:12px;line-height:1.55;margin:12px 0 0;overflow-wrap:anywhere}.risk-card{display:flex;flex-direction:column;align-items:center}.risk-card .card-head{width:100%;margin-bottom:2px}.gauge{width:min(100%,195px);height:auto;overflow:visible;margin-top:16px}.gauge-track{fill:none;stroke:#17384a;stroke-width:13;stroke-linecap:round}.gauge-progress{fill:none;stroke-width:13;stroke-linecap:round}.gauge-score{font-size:37px;font-weight:bold;fill:#f3f8fc}.gauge-status{font-size:12px;font-weight:bold}.gauge-minmax{font-size:10px;fill:#8eabba}.gauge-caption{text-align:center;color:#819cad;font-size:12px;line-height:1.5;margin-top:2px}.reasons-panel{margin-top:20px;background:#092333;border:1px solid #183a4d;border-radius:11px;padding:18px}.reasons-panel h2{font-size:16px;margin:0 0 12px}.reason{display:flex;gap:10px;align-items:flex-start;padding:10px 11px;margin:7px 0;border:1px solid #17394b;border-radius:7px;background:#071e2c;color:#c8d8e1;font-size:13px;line-height:1.5;overflow-wrap:anywhere}.reason-icon{flex:0 0 18px}.reason-icon.good{color:var(--green)}.reason-icon.warn{color:var(--amber)}.reason-icon.bad{color:var(--red)}.actions{display:flex;justify-content:flex-end;margin-top:15px}.scan-again{color:#68d5ff;text-decoration:none;border:1px solid #286078;border-radius:7px;padding:10px 13px;font-size:13px}.scan-again:hover{background:#0c3042}.empty{margin-top:25px;padding:28px;background:#092333;border:1px solid #183a4d;border-radius:11px}.empty a{color:#6bd6ff}
@media(max-width:1000px){.cards{grid-template-columns:repeat(3,minmax(0,1fr))}.risk-card{min-height:218px}}
@media(max-width:680px){.page{padding:16px 12px 28px}.cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}.card{padding:12px;min-height:205px}.search-form{flex-direction:column}.search-form button{padding:12px}.tab-hint{display:none}.results-title{font-size:17px}}
@media(max-width:430px){.cards{grid-template-columns:1fr}.card{min-height:auto}.risk-card{min-height:235px}}
</style>
</head>
<body>
<main class="page">
    <div class="top-rule"></div>
    <nav style="display:flex;justify-content:flex-end;gap:16px;margin:-7px 0 14px;font-size:13px">
        <a href="<%= request.getContextPath() %>/index.jsp" style="color:#b4cbd7;text-decoration:none">Home</a>
        <a href="<%= request.getContextPath() %>/history" style="color:#68d5ff;text-decoration:none">Scan History</a>
    </nav>
    <h1 class="lookup-title">Look up a URL or an Application</h1>
    <div class="tabs" aria-label="Lookup type">
        <span class="tab active">&#10003; URL / Domain</span>
        <span class="tab disabled" title="Application scanning is not available in this project">Application</span>
        <span class="tab-hint">Enter a URL or a domain, like https://teams.microsoft.com or slack.com</span>
    </div>
    <form class="search-form" action="<%= request.getContextPath() %>/scan" method="post">
        <input type="url" name="urlInput" maxlength="2048" required placeholder="https://example.com" value="<%= escapeHTML(scannedUrl) %>" aria-label="URL to scan">
        <button type="submit">&#9906; Look up</button>
    </form>

    <% if (scanResult != null) { %>
    <h2 class="results-title">Results for: <span><%= escapeHTML(scannedUrl) %></span></h2>
    <section class="cards" aria-label="Scan summary">
        <article class="card">
            <div class="card-head"><span class="card-icon">&#9678;</span><span class="card-title">URL<br>Intelligence</span><span class="vendor">LOCAL</span></div>
            <div class="metric"><span>Risk</span><span class="pill <%= statusClass %>"><%= escapeHTML(riskLabel) %></span></div>
            <div class="metric"><span>Score</span><strong><%= riskScore %>/100</strong></div>
            <div class="metric"><span>Domain</span></div>
            <span class="category"><%= escapeHTML(domain) %></span>
        </article>
        <article class="card">
            <div class="card-head"><span class="card-icon" style="color:#ff6474">&#9888;</span><span class="card-title">Phishing<br>Intelligence</span><span class="vendor">ML</span></div>
            <div class="metric"><span>Risk</span><span class="pill <%= statusClass %>"><%= escapeHTML(riskLabel) %></span></div>
            <div class="metric"><span>Match</span><strong><%= feedMatch ? "Yes" : "No" %></strong></div>
            <div class="metric"><span>Model</span></div>
            <p class="summary"><%= escapeHTML(mlSummary) %></p>
        </article>
<article class="card">
            <div class="card-head"><span class="card-icon">&#9673;</span><span class="card-title">AI<br>Intelligence</span><span class="vendor">AI</span></div>
            <div class="metric"><span>Estimate</span><strong><%= escapeHTML(aiSummary) %></strong></div>
            <div class="metric"><span>Analysis</span></div>
            <p class="summary"><%= escapeHTML(aiExplanation) %></p>
        </article>
        <article class="card risk-card">
            <div class="card-head"><span class="card-title">Risk Meter</span></div>
            <svg class="gauge" viewBox="0 0 220 135" role="img" aria-label="Risk score <%= riskScore %> out of 100">
                <path class="gauge-track" d="M20 112 A90 90 0 0 1 200 112" pathLength="100" />
                <path class="gauge-progress" d="M20 112 A90 90 0 0 1 200 112" pathLength="100" stroke="<%= "PHISHING".equalsIgnoreCase(status) ? "#ff5268" : ("SUSPICIOUS".equalsIgnoreCase(status) ? "#f2ad36" : "#00c58a") %>" stroke-dasharray="<%= riskScore %> 100" />
                <text class="gauge-score" x="110" y="84" text-anchor="middle"><%= riskScore %></text>
                <text class="gauge-status" x="110" y="105" text-anchor="middle" fill="<%= "PHISHING".equalsIgnoreCase(status) ? "#ff7181" : ("SUSPICIOUS".equalsIgnoreCase(status) ? "#ffc45b" : "#00dfa5") %>"><%= escapeHTML(riskLabel) %></text>
                <text class="gauge-minmax" x="15" y="130">0</text><text class="gauge-minmax" x="196" y="130">100</text>
            </svg>
            <div class="gauge-caption">Risk score from URL<br>intelligence</div>
        </article>
    </section>

    <section class="reasons-panel">
        <h2>Detection Reasons</h2>
        <% if (reasons != null && !reasons.isEmpty()) { for (String reason : reasons) {
            String reasonIcon = "LOW RISK".equalsIgnoreCase(status) ? "&#9989;" : ("PHISHING".equalsIgnoreCase(status) ? "&#10060;" : "&#9888;&#65039;");
            String reasonClass = "LOW RISK".equalsIgnoreCase(status) ? "good" : ("PHISHING".equalsIgnoreCase(status) ? "bad" : "warn");
        %>
        <div class="reason"><span class="reason-icon <%= reasonClass %>"><%= reasonIcon %></span><span><%= escapeHTML(reason) %></span></div>
        <% } } else { %>
        <div class="reason"><span class="reason-icon good">&#9989;</span><span>No suspicious characteristics detected.</span></div>
        <% } %>
        <div class="actions"><a class="scan-again" href="<%= request.getContextPath() %>/index.jsp">&#8592; Scan another URL</a></div>
    </section>
    <% } else { %>
    <section class="empty"><h2>No scan data found</h2><p>Submit a URL above to see its scan results.</p></section>
    <% } %>
</main>
</body>
</html>