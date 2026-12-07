# PromptShield — AI Security Firewall for LLM Applications

PromptShield is a real-time cybersecurity firewall designed to protect Large Language Model (LLM) applications against **Prompt Injection**, **Jailbreak Attacks**, **System Prompt Extraction**, **Indirect Prompt Injection**, **Malicious Inputs**, and **Sensitive Data Leakage (DLP)**.

---

## Architecture & Project Structure

```text
veer kelwa gdg/
├── main.py               # FastAPI server, REST API endpoints, validation & template serving
├── security_engine.py    # Core Firewall engine, policy enforcement, telemetry & LLM proxy
├── attack_detector.py    # Multi-detector engine (Regex + Obfuscation + Extensible AI Classifier)
├── data_protection.py    # Input & Output Data Leak Protection (DLP) & auto-redaction engine
├── benchmark.py          # Automated 48-prompt Red Team Simulator (24 attacks + 24 safe prompts)
├── templates/
│   └── index.html        # Cybersecurity SaaS dashboard UI
├── static/
│   ├── style.css         # Dark navy/black glassmorphism theme with purple & electric blue accents
│   └── script.js         # Frontend controller, REST integration & real-time Canvas charts
├── requirements.txt      # Python dependencies
└── README.md             # Project documentation & demo guide
```

---

## Core Capabilities

1. **Smart Prompt Scanner**: Scores prompts from `0–100`, classifies them as `SAFE`, `SUSPICIOUS`, or `MALICIOUS`, and logs detailed rule matches.
2. **Data Leak Protection (DLP)**: Detects and automatically redacts API keys (`sk-...`, `AIza...`, `AKIA...`, `ghp_...`), private keys, JWTs, database connection URIs, passwords, emails, SSNs, and Luhn-validated payment card numbers on both **inbound prompts** and **outbound AI responses**.
3. **AI Security Firewall Proxy**: Blocks dangerous prompts with clear explanations, sanitizes suspicious wrappers/PII, and forwards clean prompts to an LLM (uses `OPENAI_API_KEY` from environment if set, or falls back to a clearly labelled **Demo Mode** response).
4. **Red Team Attack Simulator**: Runs 24 adversarial attack prompts and 24 benign prompts through the live firewall engine and calculates **Accuracy**, **Precision**, **Recall**, and **False Positive Rate**. *(Test benchmark only — not proof of complete security against unseen attacks.)*
5. **Security Telemetry Dashboard**: Tracks total prompts scanned, attacks detected, requests blocked, safe requests allowed, average risk score, category distribution charts, and audit logs.

---

## Quick Start

```bash
pip install -r requirements.txt
python main.py
```

- **Dashboard URL**: `http://127.0.0.1:8000`
- **Swagger API Docs**: `http://127.0.0.1:8000/docs`
- **Optional Live LLM Integration**: Set `OPENAI_API_KEY` in your environment before starting `main.py` (never hardcode keys). Without an external key, PromptShield operates in **Demo Mode**.
