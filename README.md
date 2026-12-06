# Real-time phishing detection

Local URL rules, the Weka model, and OpenPhish feed work without an AI API.

## Gemini AI (default)

1. Create a Gemini API key in Google AI Studio: https://aistudio.google.com/apikey
2. In Windows, add a user environment variable named `GEMINI_API_KEY` with your key as its value. Keep the key private; do not paste it into source code or commit it.
3. Optionally set `AI_PROVIDER=gemini` (this is the default) and `GEMINI_MODEL=gemini-3.5-flash-lite`.
4. Close and restart VS Code/Tomcat so it receives the new environment variable, then scan a URL.

Gemini offers a free tier for eligible models, with request limits that can change. Check the current pricing and limits: https://ai.google.dev/gemini-api/docs/pricing

## Other providers

Set `AI_PROVIDER=ollama` to use local Ollama with no cloud API key. Install Ollama, run `ollama pull qwen2.5:3b`, and keep its local service running. Optional variables: `OLLAMA_MODEL` and `OLLAMA_URL`.

Set `AI_PROVIDER=openai` with `OPENAI_API_KEY` to use OpenAI, or `AI_PROVIDER=off` to disable AI. OpenAI requests may incur charges.

AI evaluates the URL text and local detector signals only; it does not visit the URL or verify live page content. Treat its result as advisory. If a provider is unavailable, local rules and Weka ML continue to scan.