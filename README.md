# Phishing Detection System

A Java web application that checks submitted URLs with local rules, a Weka machine-learning model, and a cached OpenPhish community feed. It includes a scan dashboard, detailed result page, and MySQL-backed scan history.

## Features

- URL/domain scanning through the `/scan` endpoint.
- Risk score and classification: **LOW RISK** (0–29), **SUSPICIOUS** (30–59), or **PHISHING** (60–100).
- Local URL rules and a trained Weka model. Model vote percentages are estimates, not calibrated probabilities.
- OpenPhish feed lookup, refreshed periodically when internet access is available.
- Optional AI second opinion from Gemini, Ollama, or OpenAI.
- Responsive scan, result, and history pages. Each history row can submit the saved URL for a fresh scan.

## Requirements

- JDK 21 or newer.
- Apache Tomcat 10.1 (Jakarta Servlet 6).
- MySQL Server for scan-history storage. The URL rules and ML scan can still run when history storage is unavailable.
- Project libraries in `src/main/webapp/WEB-INF/lib` (Weka and one MySQL Connector/J version).

This is an Eclipse Dynamic Web Project; there is no Maven `pom.xml` in this project. The checked-in Eclipse classpath expects Java 21 and Tomcat 10.1.

## Database setup

1. Start MySQL.
2. Create the database and table expected by `HistoryDAO`:

```sql
CREATE DATABASE IF NOT EXISTS PhishingDetection;
USE PhishingDetection;

CREATE TABLE IF NOT EXISTS scan_history (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    scannedURL TEXT NOT NULL,
    status VARCHAR(40) NOT NULL,
    riskScore INT NOT NULL,
    detectionReasone TEXT,
    scanDate TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
```

3. Check `src/main/java/com/phishing/dao/DBConnection.java`. It currently uses a local MySQL URL and credentials directly in source. Change these to match your local MySQL setup before running. Do not commit a real database password.
4. Keep only one MySQL Connector/J jar in `src/main/webapp/WEB-INF/lib` to avoid duplicate-driver conflicts.

## Run with Tomcat

### Eclipse

1. Import the project as an **Existing Project**.
2. Set the project JRE to JDK 21 and the target runtime to Apache Tomcat 10.1.
3. Add the project to the Tomcat server and start it.
4. Open `http://localhost:8080/PhishingDetectionSystem/`.

### VS Code

Open the project folder and install the Java and Tomcat extensions. Configure Tomcat 10.1 as the server, deploy this web project, then start the server. Open `http://localhost:8080/PhishingDetectionSystem/`.

The project root is the homepage. Scan submissions post to `/scan`; history is available at `/history`. If you change JSPs or Java code, clean/rebuild and republish the application to Tomcat.

## AI providers

The app defaults to Gemini when `GEMINI_API_KEY` is available. Without a configured provider, scanning still uses local rules and Weka ML.

### Gemini (default)

1. Create a Gemini API key in [Google AI Studio](https://aistudio.google.com/apikey).
2. Add a Windows **User environment variable** named `GEMINI_API_KEY` and set its value to the key. Never paste the key into source code or commit it.
3. Optionally set `AI_PROVIDER=gemini` and `GEMINI_MODEL=gemini-3.5-flash-lite`.
4. Close and reopen VS Code/Eclipse and restart Tomcat so it receives the environment variable.

Gemini has a free tier for eligible models; limits and availability can change. Review [current Gemini API pricing](https://ai.google.dev/gemini-api/docs/pricing). Free-tier data-use terms may differ from paid-tier terms. The AI receives the submitted URL text and local detector signals; it does not visit the URL or verify live page content. Treat its assessment as advisory.

### Ollama (local)

Install [Ollama for Windows](https://ollama.com/download/windows), then run:

```powershell
ollama pull qwen2.5:3b
```

Keep Ollama running, set `AI_PROVIDER=ollama`, and restart Tomcat. Optional settings: `OLLAMA_MODEL` and `OLLAMA_URL` (default `http://localhost:11434/api/chat`). This uses local compute and does not require a cloud API key.

### OpenAI or no AI

- OpenAI: set `AI_PROVIDER=openai` and `OPENAI_API_KEY`; optionally set `OPENAI_MODEL`. API usage may incur charges.
- Disable AI: set `AI_PROVIDER=off`.

Never store API keys in the repository or paste them into chat.

## Model

The scanner loads the deployed model from `src/main/webapp/WEB-INF/models/phishing_model.model`. A copy is also kept under `models/` for project use. To train using the PhiUSIIL CSV dataset, run PowerShell from the project root:

```powershell
.\scripts\Train-PhiUSIIL.ps1 -DatasetPath "C:\path\to\PhiUSIIL_Phishing_URL_Dataset.csv"
```

The script evaluates a holdout split before updating the runtime model. Restart or republish Tomcat after training so the app loads the new model.

## Troubleshooting

- **History is empty or unavailable:** make sure MySQL is running, the `PhishingDetection` database and `scan_history` table exist, and `DBConnection.java` has the correct local connection settings.
- **AI analysis unavailable:** verify the selected provider and its environment variables, then fully restart the IDE and Tomcat. Local rules and Weka ML should continue to scan.
- **Model unavailable:** verify the model file exists under `src/main/webapp/WEB-INF/models/` and republish the web app.
- **Tomcat still shows an old page:** stop Tomcat, clean/rebuild the project, republish, and start it again.