<%@ page language="java" contentType="text/html; charset=UTF-8"
    pageEncoding="UTF-8"%>

<%@ page import="java.util.List" %>
<%@ page import="com.phishing.module.ScanHistory" %>

<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>URL Scan History - Phishing Detector</title>

<style>

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    padding: 30px;
    font-family: Arial, sans-serif;
    background: #101827;
    color: white;
}

.container {
    max-width: 1400px;
    margin: auto;
}

h1 {
    text-align: center;
    color: #38bdf8;
    margin-bottom: 10px;
}

.subtitle {
    text-align: center;
    color: #94a3b8;
    margin-bottom: 30px;
}

.dashboard {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 18px;
    margin: 30px 0;
}

.card {
    background: #1e293b;
    padding: 22px;
    border-radius: 10px;
    text-align: center;
    border: 1px solid #334155;
}

.card h3 {
    color: #94a3b8;
    font-size: 14px;
}

.card p {
    font-size: 28px;
    font-weight: bold;
    margin: 10px 0;
}

.total { color: #38bdf8; }
.phishing-count { color: #ff5555; }
.suspicious-count { color: orange; }
.safe-count { color: #4ade80; }

.table-container {
    overflow-x: auto;
    background: #1e293b;
    border-radius: 10px;
    margin-top: 25px;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 950px;
}

th, td {
    padding: 15px;
    border-bottom: 1px solid #334155;
    text-align: left;
    overflow-wrap: anywhere;
}

th {
    background: #0f172a;
    color: #38bdf8;
}

tr:hover {
    background: #334155;
}

.phishing {
    color: #ff5555;
    font-weight: bold;
}

.suspicious {
    color: orange;
    font-weight: bold;
}

.safe {
    color: #4ade80;
    font-weight: bold;
}

.risk {
    font-weight: bold;
}

.url {
    color: #38bdf8;
    text-decoration: none;
}

.url:hover {
    text-decoration: underline;
}

.back {
    display: inline-block;
    margin-top: 25px;
    padding: 12px 22px;
    background: #2563eb;
    color: white;
    text-decoration: none;
    border-radius: 6px;
}

.back:hover {
    background: #1d4ed8;
}

.empty {
    text-align: center;
    color: orange;
    padding: 40px;
}

@media(max-width: 800px) {
    body {
        padding: 15px;
    }

    .dashboard {
        grid-template-columns: repeat(2, 1fr);
    }
}

@media(max-width: 450px) {
    .dashboard {
        grid-template-columns: 1fr;
    }
}

</style>
</head>

<body>

<div class="container">

<h1>🛡 URL Scan History</h1>

<p class="subtitle">
Phishing Detection System - Security Dashboard
</p>

<a href="index.jsp" class="back">← Back to Home</a>

<%

List<ScanHistory> historyList =
    (List<ScanHistory>) request.getAttribute("historyList");

int total = 0;
int phishing = 0;
int suspicious = 0;
int safe = 0;

if (historyList != null) {

    total = historyList.size();

    for (ScanHistory h : historyList) {

        String s = h.getStatus();

        if ("PHISHING".equalsIgnoreCase(s)) {
            phishing++;
        }
        else if ("SUSPICIOUS".equalsIgnoreCase(s)) {
            suspicious++;
        }
        else {
            safe++;
        }
    }
}

%>

<div class="dashboard">

    <div class="card">
        <h3>Total Scans</h3>
        <p class="total"><%= total %></p>
    </div>

    <div class="card">
        <h3>Phishing URLs</h3>
        <p class="phishing-count"><%= phishing %></p>
    </div>

    <div class="card">
        <h3>Suspicious URLs</h3>
        <p class="suspicious-count"><%= suspicious %></p>
    </div>

    <div class="card">
        <h3>Low Risk URLs</h3>
        <p class="safe-count"><%= safe %></p>
    </div>

</div>

<%

if (historyList != null && !historyList.isEmpty()) {

%>

<div class="table-container">

<table>

<tr>
    <th>ID</th>
    <th>Scanned URL</th>
    <th>Status</th>
    <th>Risk Score</th>
    <th>Detection Reasons</th>
    <th>Scan Date</th>
</tr>

<%

for (ScanHistory history : historyList) {

    String status = history.getStatus();

    String cssClass = "safe";

    if ("PHISHING".equalsIgnoreCase(status)) {
        cssClass = "phishing";
    }
    else if ("SUSPICIOUS".equalsIgnoreCase(status)) {
        cssClass = "suspicious";
    }

    String scannedUrl = history.getScannedUrl();

%>

<tr>

    <td><%= history.getId() %></td>

    <td>
        <a class="url"
           href="<%= scannedUrl %>"
           target="_blank"
           rel="noopener noreferrer">
           <%= scannedUrl %>
        </a>
    </td>

    <td class="<%= cssClass %>">
        <%= status %>
    </td>

    <td class="risk">
        <%= history.getRiskScore() %>/100
    </td>

    <td>
        <%= history.getDetectionReasons() %>
    </td>

    <td>
        <%= history.getScanDate() %>
    </td>

</tr>

<%
}
%>

</table>

</div>

<%
} else {
%>

<div class="empty">

    <h2>No Scan History Found!</h2>

    <p>Scan a URL to see its history here.</p>

</div>

<%
}
%>

</div>

</body>
</html>