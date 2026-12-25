# AI API Gateway Guard

A lightweight Python FastAPI security middleware proxy that protects Large Language Model (LLM) inference endpoints against automated bot floods and outbound sensitive data/PII leakage.

## Security Architecture
1. **Bot Flood Mitigation & Challenge Gate:** Enforces per-IP sliding-window rate limiting (`HTTP 429`) and provides a cryptographic challenge-response verification endpoint (`/challenge`) to issue time-bounded access tokens (`X-Gateway-Token`).
2. **Regex PII & Credential Scrubbing:** Inspects incoming JSON prompt payloads to redact emails, IPv4 addresses, and known API key prefixes (`sk-...`, `ghp_...`, `AKIA...`) prior to upstream model forwarding.
3. **Shannon Entropy Secret Detection:** Computes per-token bit entropy (`H >= 4.3`) to catch unstructured high-entropy secrets and session tokens missed by static regular expressions.

## Quick Start
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Run automated verification suite (PII redaction, rate-limit flood, challenge unlock)
python3 test_guard.py

# Or start the live FastAPI proxy server on port 8000
python3 gateway_guard.py

