import re
import math
import time
import uuid
import hashlib
from collections import defaultdict
from typing import Dict, Any, Tuple, List
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(
    title="AI API Gateway Guard",
    description="Zero-trust security proxy for LLM endpoints: bot rate-limiting, challenge verification, and PII/secret redaction.",
    version="1.0.0"
)

# Security & Rate-Limit Configuration
RATE_LIMIT_MAX_REQUESTS = 5
RATE_LIMIT_WINDOW_SEC = 10
ENTROPY_THRESHOLD = 4.3  # Threshold for flagging high-entropy secret tokens

request_log: Dict[str, List[float]] = defaultdict(list)
active_challenges: Dict[str, str] = {}
verified_tokens: Dict[str, float] = {}

# Regex rules for structured PII & common credential formats
REDACTION_PATTERNS = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("API_KEY", re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("SSN_OR_ID", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
]

class ChatPayload(BaseModel):
    prompt: str
    metadata: Dict[str, Any] = {}

def shannon_entropy(token: str) -> float:
    """Calculate Shannon entropy (bits per character) to detect high-entropy secrets."""
    if not token:
        return 0.0
    freq = defaultdict(int)
    for ch in token:
        freq[ch] += 1
    length = len(token)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())

def sanitize_text(text: str) -> Tuple[str, List[str]]:
    """Redact structured PII via regex and unstructured secrets via Shannon entropy."""
    redacted = text
    findings = []

    for label, pattern in REDACTION_PATTERNS:
        matches = pattern.findall(redacted)
        if matches:
            findings.append(f"{label}({len(matches)})")
            redacted = pattern.sub(f"[REDACTED_{label}]", redacted)

    # Check remaining long alphanumeric tokens for high cryptographic entropy
    words = redacted.split()
    sanitized_words = []
    high_entropy_hits = 0
    for word in words:
        clean = word.strip(".,;:!?\"'()[]{}")
        if (
            not clean.startswith("[REDACTED_")
            and len(clean) >= 20
            and any(c.isdigit() for c in clean)
            and any(c.isalpha() for c in clean)
            and shannon_entropy(clean) >= ENTROPY_THRESHOLD
        ):
            high_entropy_hits += 1
            sanitized_words.append("[REDACTED_HIGH_ENTROPY_SECRET]")
        else:
            sanitized_words.append(word)

    if high_entropy_hits:
        findings.append(f"HIGH_ENTROPY_SECRET({high_entropy_hits})")

    return " ".join(sanitized_words), findings

def enforce_rate_limit(client_ip: str) -> None:
    now = time.time()
    timestamps = [t for t in request_log[client_ip] if (now - t) <= RATE_LIMIT_WINDOW_SEC]
    timestamps.append(now)
    request_log[client_ip] = timestamps

    if len(timestamps) > RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail="Bot flood protection triggered: rate limit exceeded. Request /challenge to verify."
        )

@app.get("/challenge")
def issue_challenge():
    """Issue a lightweight proof-of-work / CAPTCHA-style challenge to unlock a gateway token."""
    challenge_id = uuid.uuid4().hex[:12]
    nonce = uuid.uuid4().hex[:6].upper()
    active_challenges[challenge_id] = nonce
    return {
        "challenge_id": challenge_id,
        "instruction": f"Compute SHA256('{nonce}') prefix (first 8 hex chars) to prove non-bot client.",
        "nonce": nonce
    }

@app.post("/challenge/verify")
def verify_challenge(challenge_id: str, solution: str):
    expected_nonce = active_challenges.pop(challenge_id, None)
    if not expected_nonce:
        raise HTTPException(status_code=400, detail="Invalid or expired challenge_id")

    expected_hash = hashlib.sha256(expected_nonce.encode()).hexdigest()[:8]
    if solution.strip().lower() != expected_hash:
        raise HTTPException(status_code=403, detail="Challenge verification failed")

    token = f"gw_{uuid.uuid4().hex}"
    verified_tokens[token] = time.time() + 1800  # 30-minute verified lease
    return {"status": "verified", "gateway_token": token, "ttl_seconds": 1800}

@app.post("/v1/chat/guard")
async def guarded_llm_proxy(
    payload: ChatPayload,
    request: Request,
    x_gateway_token: str = Header(default=None)
):
    client_ip = request.client.host if request.client else "unknown"

    # 1. Enforce sliding-window rate limit unless client holds a valid verified token
    token_expiry = verified_tokens.get(x_gateway_token or "", 0)
    if time.time() >= token_expiry:
        enforce_rate_limit(client_ip)

    # 2. Inspect & redact PII / credentials before upstream LLM forwarding
    sanitized_prompt, redactions = sanitize_text(payload.prompt)

    # 3. Forward sanitized payload to simulated upstream LLM inference engine
    upstream_response = {
        "model": "protected-llm-endpoint",
        "sanitized_prompt_received": sanitized_prompt,
        "completion": f"Processed safe prompt ({len(sanitized_prompt)} chars) with zero raw PII exposure."
    }

    return JSONResponse(
        status_code=200,
        content={
            "gateway_status": "forwarded",
            "client_ip": client_ip,
            "redactions_applied": redactions,
            "upstream": upstream_response
        }
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
