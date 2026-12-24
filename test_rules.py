
from rule_engine import evaluate_rules

tests = [
    ("Normal request", "GET /home HTTP/1.1", False),
    ("SQL Injection", "GET /test?id=' OR 1=1 --", True),
    ("XSS", "GET /test?q=<script>alert(1)</script>", True),
    ("Path Traversal", "GET /../../etc/passwd", True),
    ("Command Injection", "GET /test?cmd=;cat /etc/passwd", True),
    ("CRLF Injection", "GET /test?x=%0d%0aSet-Cookie:evil=true", True),
    ("Server-side include", 'GET /test?q=<!--#exec cmd="ls /"-->', True),
    ("Backup file request", "GET /config/settings.bak", True),
    ("Injected parameter marker", "GET /test?value=injected_param", True),
    ("Null byte", "GET /test?value=%00", True),
    ("Benign command-like text", "GET /test?pwd=env olvente", False),
]

print("===== RULE ENGINE TESTS =====")

for name, payload, expected_malicious in tests:
    score, reasons = evaluate_rules(payload, payload)
    detected = score >= 8
    assert detected == expected_malicious, (
        f"{name}: expected malicious={expected_malicious}, got score={score}"
    )

    print(f"\n{name}")
    print("Score:", score)
    print("Reasons:", reasons)

print("\nAll rule tests passed.")
