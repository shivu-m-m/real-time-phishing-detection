<%@ page language="java"
    contentType="text/html; charset=UTF-8"
    pageEncoding="UTF-8" %>

<!DOCTYPE html>
<html lang="en">

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width, initial-scale=1.0">

<title>Phishing URL Detector</title>

<style>

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
    font-family: Arial, sans-serif;
}

body {

    min-height: 100vh;

    background: linear-gradient(
        135deg,
        #101d35,
        #172f50,
        #243b55
    );

    display: flex;
    justify-content: center;
    align-items: center;

    color: white;
}

.container {

    width: 90%;
    max-width: 600px;

    background: rgba(255,255,255,0.08);

    padding: 40px 30px;

    border-radius: 18px;

    text-align: center;

    box-shadow: 0 10px 35px rgba(0,0,0,0.3);

    border: 1px solid rgba(255,255,255,0.15);
}

.icon {

    font-size: 55px;
    margin-bottom: 15px;
}

h1 {

    font-size: 30px;
    margin-bottom: 12px;
}

.description {

    color: #cbd5e1;
    font-size: 15px;

    line-height: 1.6;

    margin-bottom: 30px;
}

form {

    display: flex;
    flex-direction: column;
    gap: 15px;
}

input {

    width: 100%;

    padding: 16px;

    border: 2px solid #64748b;

    border-radius: 10px;

    outline: none;

    font-size: 15px;

    background: #f8fafc;

    color: #1e293b;
}

input:focus {

    border-color: #38bdf8;
}

button {

    padding: 15px;

    border: none;

    border-radius: 10px;

    background: #0ea5e9;

    color: white;

    font-size: 17px;

    font-weight: bold;

    cursor: pointer;
}

button:hover {

    background: #0284c7;
}

.features {

    display: flex;

    justify-content: space-around;

    gap: 15px;

    margin-top: 30px;

    flex-wrap: wrap;
}

.feature {

    color: #cbd5e1;
    font-size: 13px;
}

.feature span {

    display: block;

    font-size: 25px;

    margin-bottom: 8px;
}

.footer {

    margin-top: 30px;

    font-size: 12px;

    color: #94a3b8;
}

</style>

</head>

<body>

<div class="container">

    <div class="icon">🛡️</div>

    <h1>Phishing URL Detector</h1>

    <p class="description">

        Protect yourself from online threats.

        Enter a website URL below to check whether
        it has suspicious characteristics.

    </p>

    <form action="${pageContext.request.contextPath}/scan"
          method="post">

        <input
            type="text"
            name="urlInput"
            placeholder="https://example.com"
            maxlength="2048"
            required>

        <button type="submit">

            🔍 Scan URL

        </button>

    </form>

    <div class="features">

        <div class="feature">

            <span>🔒</span>

            URL Security Check

        </div>

        <div class="feature">

            <span>⚡</span>

            Quick Analysis

        </div>

        <div class="feature">

            <span>🛡️</span>

            Threat Detection

        </div>

    </div>

    <div class="footer">

        © 2026 Phishing URL Detector |
        Stay Safe Online

    </div>

</div>

</body>

</html>