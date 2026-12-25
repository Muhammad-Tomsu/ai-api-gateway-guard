import hashlib
from fastapi.testclient import TestClient
from gateway_guard import app

client = TestClient(app)

def run_demo():
    print("=== 1. Testing PII & High-Entropy Secret Redaction ===")
    sensitive_prompt = (
        "Analyze server logs for admin@corp-internal.org at 192.168.10.45 "
        "using key sk-98a7sd98a7sd98a7sd98a7sd and secret token X9kL2pQ8mZ4vR7wN1bC5xY0j."
    )
    res = client.post("/v1/chat/guard", json={"prompt": sensitive_prompt})
    print("Status:", res.status_code)
    print("Redactions Applied:", res.json()["redactions_applied"])
    print("Sanitized Prompt Forwarded:", res.json()["upstream"]["sanitized_prompt_received"])

    print("\n=== 2. Testing Automated Bot Flood Rate-Limiting ===")
    for i in range(1, 7):
        r = client.post("/v1/chat/guard", json={"prompt": f"Automated ping #{i}"})
        print(f"Request #{i} -> HTTP {r.status_code}")

    print("\n=== 3. Testing Challenge-Response Unlock ===")
    chal = client.get("/challenge").json()
    solution = hashlib.sha256(chal["nonce"].encode()).hexdigest()[:8]
    verify = client.post("/challenge/verify", params={"challenge_id": chal["challenge_id"], "solution": solution}).json()
    token = verify["gateway_token"]
    unlocked = client.post(
        "/v1/chat/guard",
        headers={"X-Gateway-Token": token},
        json={"prompt": "Verified client request after challenge"}
    )
    print("Unlocked Request Status:", unlocked.status_code, "| Gateway Status:", unlocked.json()["gateway_status"])

if __name__ == "__main__":
    run_demo()
