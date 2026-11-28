<%@ page language="java"
    contentType="text/html; charset=UTF-8"
    pageEncoding="UTF-8" %>

<%@ page import="com.phishing.module.URL" %>

<%@ page import="java.util.List" %>

<%!

    public String escapeHTML(String value) {

        if (value == null) {
            return "";
        }

        return value
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;");
    }

%>

<%

    URL scanResult =
        (URL) request.getAttribute("scanResult");

    String status = "";
    String badgeClass = "";
    String scoreColor = "";

    if (scanResult != null) {

        status = scanResult.getStatus();

        if ("PHISHING".equalsIgnoreCase(status)) {

            badgeClass = "danger";
            scoreColor = "#dc3545";

        } else if ("SUSPICIOUS".equalsIgnoreCase(status)) {

            badgeClass = "warning";
            scoreColor = "#d97706";

        } else if ("INVALID URL".equalsIgnoreCase(status)) {

            badgeClass = "secondary";
            scoreColor = "#64748b";

        } else {

            badgeClass = "success";
            scoreColor = "#198754";
        }
    }

%>

<!DOCTYPE html>

<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>Phishing Detection Result</title>

<style>

body {

    background: #f4f6f9;

    font-family: Arial, sans-serif;

    margin: 0;

    padding: 20px;
}

.result-card {

    max-width: 600px;

    margin: 40px auto;

    background: white;

    padding: 35px;

    border-radius: 16px;

    box-shadow: 0 10px 30px rgba(0,0,0,0.08);
}

h2 {

    text-align: center;

    color: #1e293b;

    margin-bottom: 30px;
}

.label {

    font-weight: bold;

    color: #64748b;

    font-size: 13px;

    margin-bottom: 10px;

    display: block;
}

.url-box {

    padding: 15px;

    background: #f1f5f9;

    border: 1px solid #ddd;

    border-radius: 8px;

    overflow-wrap: anywhere;

    color: #334155;
}

.status {

    display: inline-block;

    padding: 10px 20px;

    border-radius: 30px;

    font-weight: bold;

    color: white;
}

.danger {

    background: #dc3545;
}

.warning {

    background: #ffc107;

    color: #212529;
}

.success {

    background: #198754;
}

.secondary {

    background: #64748b;
}

.details {

    display: flex;

    justify-content: space-around;

    text-align: center;

    margin: 30px 0;
}

.score {

    font-size: 30px;

    font-weight: bold;
}

.reason {

    padding: 12px;

    background: #f8fafc;

    border-left: 4px solid #dc3545;

    margin-bottom: 10px;

    border-radius: 5px;
}

.btn {

    display: inline-block;

    padding: 12px 25px;

    background: #0d6efd;

    color: white;

    text-decoration: none;

    border-radius: 25px;

    margin-top: 20px;
}

.btn:hover {

    background: #084298;
}

.center {

    text-align: center;
}

</style>

</head>

<body>

<% if (scanResult != null) { %>

<div class="result-card">

    <h2>🛡️ Scan Results</h2>

    <div>

        <span class="label">URL CHECKED</span>

        <div class="url-box">

            <%= escapeHTML(scanResult.getUrl()) %>

        </div>

    </div>

    <div class="details">

        <div>

            <span class="label">STATUS</span>

            <span class="status <%= badgeClass %>">

                <%= escapeHTML(status) %>

            </span>

        </div>

        <div>

            <span class="label">RISK SCORE</span>

            <div class="score"
                 style="color:<%= scoreColor %>">

                <%= scanResult.getRiskScore() %>/100

            </div>

        </div>

    </div>

    <h3>Detection Reasons</h3>

    <%

        List<String> reasons = scanResult.getReasons();

        if (reasons != null && !reasons.isEmpty()) {

            for (String reason : reasons) {

    %>

        <div class="reason">

            ⚠️ <%= escapeHTML(reason) %>

        </div>

    <%

            }

        } else {

    %>

        <div class="reason">

            No suspicious characteristics detected.

        </div>

    <%

        }

    %>

    <div class="center">

        <a href="<%= request.getContextPath() %>/index.jsp"
           class="btn">

            Scan Another URL

        </a>

    </div>

</div>

<% } else { %>

<div class="result-card center">

    <h2>No Scan Data Found</h2>

    <p>Please submit a URL from the homepage.</p>

    <a href="<%= request.getContextPath() %>/index.jsp"
       class="btn">

        Go Home

    </a>

</div>

<% } %>

</body>

</html>