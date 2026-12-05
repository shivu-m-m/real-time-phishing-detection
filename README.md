# real-time-phishing-detection
Real-time malicious &amp; phishing URL detection system using machine learning and live feature extraction.

## Optional OpenAI analysis

The scanner can combine the local URL rules and Weka model with a second opinion from the OpenAI Responses API. It sends the submitted URL and the local detector signals to OpenAI. The model does not visit the URL, so it cannot verify live page content or reputation. The AI result is shown separately and may raise, but never lower, the local risk score.

Set OPENAI_API_KEY in the environment used by Tomcat. The default model is gpt-6.2-astra; override it with OPENAI_MODEL. Do not put API keys in source files or commit them. API requests may incur usage charges. Without the key, the app continues with its local rules and Weka model.