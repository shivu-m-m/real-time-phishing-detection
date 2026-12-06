<%@ page language="java" contentType="text/html; charset=UTF-8" pageEncoding="UTF-8" %>
<%@ page import="java.util.List" %>
<%@ page import="com.phishing.module.ScanHistory" %>
<%@ page import="java.util.Locale" %>

<%!
    public String escapeHTML(String value) {
        if (value == null) return "";
        return value.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }
    public boolean isWebUrl(String value) {
        return value != null && value.matches("(?i)^https?://[^\\s]+$");
    }
%>

<%
    List<ScanHistory> historyList = (List<ScanHistory>) request.getAttribute("historyList");
    int total = historyList == null ? 0 : historyList.size();
    int phishing = 0, suspicious = 0, safe = 0, invalid = 0;
    if (historyList != null) {
        for (ScanHistory item : historyList) {
            String itemStatus = item.getStatus();
            if ("PHISHING".equalsIgnoreCase(itemStatus)) phishing++;
            else if ("SUSPICIOUS".equalsIgnoreCase(itemStatus)) suspicious++;
            else if ("LOW RISK".equalsIgnoreCase(itemStatus)) safe++;
            else invalid++;
        }
    }
%>

<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Scan History | Phishing URL Intelligence</title>
<style>
:root{color-scheme:dark;--bg:#061b28;--panel:#092333;--line:#18394b;--text:#f1f7fb;--muted:#819cad;--cyan:#18c8e9;--green:#00c58a;--amber:#f2ad36;--red:#ff5268;--blue:#1597d4}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(ellipse at 55% 0,#10354a 0,#071e2c 58%,#061722 100%);color:var(--text);font-family:Arial,Helvetica,sans-serif}.page{max-width:1180px;margin:0 auto;padding:24px 18px 44px}.top-rule{height:1px;background:#214354;margin-bottom:16px}.topbar{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:25px}.brand{font-size:15px;font-weight:700;letter-spacing:.2px}.brand-mark{color:var(--green);margin-right:8px}.nav{display:flex;gap:9px;flex-wrap:wrap}.nav a{color:#b9d0dc;text-decoration:none;border:1px solid #25485b;border-radius:7px;padding:9px 12px;font-size:12px}.nav a:hover,.nav a.current{color:#68d5ff;background:#0b293a;border-color:#286078}.heading{display:flex;justify-content:space-between;align-items:flex-end;gap:12px;margin-bottom:17px}.heading h1{font-size:22px;margin:0 0 6px}.heading p{color:var(--muted);font-size:13px;margin:0}.record-count{color:#8aa5b5;font-size:12px;white-space:nowrap}.summary-grid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-bottom:19px}.stat{background:linear-gradient(155deg,#0b293a,#071e2c);border:1px solid var(--line);border-radius:10px;padding:15px 16px;min-height:105px}.stat-label{font-size:12px;color:var(--muted);margin-bottom:12px}.stat-value{font-size:27px;font-weight:700}.stat.total .stat-value{color:var(--cyan)}.stat.phish .stat-value{color:var(--red)}.stat.suspicious .stat-value{color:var(--amber)}.stat.safe .stat-value{color:var(--green)}.stat.invalid .stat-value{color:#a9bdca}.table-panel{background:#092333;border:1px solid var(--line);border-radius:11px;overflow:hidden}.table-head{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:16px 18px;border-bottom:1px solid var(--line)}.table-head h2{font-size:15px;margin:0}.table-head span{font-size:11px;color:var(--muted)}.table-scroll{overflow-x:auto}table{width:100%;min-width:900px;border-collapse:collapse}th,td{text-align:left;padding:13px 14px;border-bottom:1px solid #173749;vertical-align:top;font-size:12px}th{background:#071e2c;color:#83a4b8;font-size:10px;text-transform:uppercase;letter-spacing:.6px;position:sticky;top:0}tbody tr:hover{background:#0d2a3b}tbody tr:last-child td{border-bottom:0}.id{color:#7893a4}.url{display:block;color:#69d4ff;text-decoration:none;max-width:370px;overflow-wrap:anywhere;line-height:1.45}.url:hover{text-decoration:underline}.status-pill{display:inline-block;border-radius:20px;padding:5px 8px;font-size:10px;font-weight:700;white-space:nowrap}.status-pill.phishing{color:#ff8d9a;background:#351b28;border:1px solid #633345}.status-pill.suspicious{color:#ffce73;background:#352b1a;border:1px solid #65502a}.status-pill.safe{color:#50e3b0;background:#092e27;border:1px solid #17634e}.status-pill.invalid{color:#bdccd5;background:#1a2b35;border:1px solid #344c5a}.score{font-weight:700;white-space:nowrap}.date{color:#9db1bd;white-space:nowrap}details{max-width:270px}summary{color:#9fc3d5;cursor:pointer;white-space:nowrap}details p{margin:8px 0 0;color:#c3d2db;line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere;max-height:150px;overflow:auto}.rescan{background:#087eaf;color:#fff;border:0;border-radius:6px;padding:8px 10px;font-size:11px;font-weight:700;cursor:pointer;white-space:nowrap}.rescan:hover{background:#086a94}.empty{padding:42px 20px;text-align:center}.empty-icon{font-size:28px;color:var(--cyan);margin-bottom:9px}.empty h2{font-size:17px;margin:0 0 8px}.empty p{font-size:12px;color:var(--muted);margin:0 0 16px}.primary-link{display:inline-block;padding:10px 13px;background:#078dca;color:white;text-decoration:none;border-radius:7px;font-size:12px;font-weight:bold}.primary-link:hover{background:#0879aa}.footer{margin-top:18px;color:#607f91;text-align:center;font-size:10px}
@media(max-width:900px){.summary-grid{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media(max-width:600px){.page{padding:16px 11px 30px}.topbar,.heading{align-items:flex-start;flex-direction:column}.summary-grid{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}.stat{min-height:90px;padding:12px}.stat-value{font-size:23px}.record-count{white-space:normal}.nav a{padding:8px 10px}}
</style>
</head>
<body>
<main class="page">
    <div class="top-rule"></div>
    <header class="topbar">
        <div class="brand"><span class="brand-mark">&#10022;</span>Phishing URL Intelligence</div>
        <nav class="nav" aria-label="Main navigation">
            <a href="<%= request.getContextPath() %>/index.jsp">Dashboard / Scan</a>
            <a href="<%= request.getContextPath() %>/history" class="current" aria-current="page">Scan History</a>
        </nav>
    </header>

    <section class="heading">
        <div><h1>Scan History</h1><p>Review previous URL checks and open a fresh result when needed.</p></div>
        <span class="record-count">Showing <%= total %> scan<%= total == 1 ? "" : "s" %> &middot; newest first</span>
    </section>

    <section class="summary-grid" aria-label="History summary">
        <article class="stat total"><div class="stat-label">Total scans</div><div class="stat-value"><%= total %></div></article>
        <article class="stat phish"><div class="stat-label">Phishing</div><div class="stat-value"><%= phishing %></div></article>
        <article class="stat suspicious"><div class="stat-label">Suspicious</div><div class="stat-value"><%= suspicious %></div></article>
        <article class="stat safe"><div class="stat-label">Low risk</div><div class="stat-value"><%= safe %></div></article>
        <article class="stat invalid"><div class="stat-label">Invalid / other</div><div class="stat-value"><%= invalid %></div></article>
    </section>

    <section class="table-panel">
        <% if (historyList != null && !historyList.isEmpty()) { %>
        <div class="table-head"><h2>Recent URL scans</h2><span>Select “View result” to run that URL through the current scanner again.</span></div>
        <div class="table-scroll">
            <table>
                <thead><tr><th>ID</th><th>Scanned URL</th><th>Status</th><th>Risk score</th><th>Scan date</th><th>Detection details</th><th>Action</th></tr></thead>
                <tbody>
                <% for (ScanHistory history : historyList) {
                    String status = history.getStatus() == null ? "UNKNOWN" : history.getStatus();
                    String statusClass = "LOW RISK".equalsIgnoreCase(status) ? "safe" :
                            ("SUSPICIOUS".equalsIgnoreCase(status) ? "suspicious" :
                            ("PHISHING".equalsIgnoreCase(status) ? "phishing" : "invalid"));
                    String scannedUrl = history.getScannedUrl() == null ? "" : history.getScannedUrl();
                    String escapedUrl = escapeHTML(scannedUrl);
                    boolean webUrl = isWebUrl(scannedUrl);
                %>
                    <tr>
                        <td class="id">#<%= history.getId() %></td>
                        <td>
                            <% if (webUrl) { %><a class="url" href="<%= escapedUrl %>" target="_blank" rel="noopener noreferrer"><%= escapedUrl %></a>
                            <% } else { %><span class="url"><%= escapedUrl %></span><% } %>
                        </td>
                        <td><span class="status-pill <%= statusClass %>"><%= escapeHTML(status) %></span></td>
                        <td class="score"><%= history.getRiskScore() %>/100</td>
                        <td class="date"><%= history.getScanDate() == null ? "—" : escapeHTML(history.getScanDate().toString()) %></td>
                        <td><details><summary>View reasons</summary><p><%= escapeHTML(history.getDetectionReasons()) %></p></details></td>
                        <td><form action="<%= request.getContextPath() %>/scan" method="post" style="margin:0"><input type="hidden" name="urlInput" value="<%= escapedUrl %>"><button class="rescan" type="submit">View result</button></form></td>
                    </tr>
                <% } %>
                </tbody>
            </table>
        </div>
        <% } else { %>
        <div class="empty"><div class="empty-icon">&#9678;</div><h2>No scan history yet</h2><p>Scan a URL and its result will appear here.</p><a class="primary-link" href="<%= request.getContextPath() %>/index.jsp">Scan a URL</a></div>
        <% } %>
    </section>
    <footer class="footer">Phishing URL Detection System &middot; History entries are loaded from your local database.</footer>
</main>
</body>
</html>