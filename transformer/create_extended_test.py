
import csv
import json
import random
from pathlib import Path
from urllib.parse import quote, unquote
from html import unescape


# ==========================================
# 1. OUTPUT LOCATION
# ==========================================

OUTPUT_FILE = Path(__file__).parent / "data" / "extended_test.csv"
OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)


# ==========================================
# 2. TEST PAYLOADS
# ==========================================

samples = {
    "normal": [
        "search=mobile phones",
        "category=electronics",
        "page=2",
        "sort=price",
        "product_id=105",
        "username=student",
        "email=user@example.com",
        "status=active",
        "city=coimbatore",
        "language=english",
        "message=hello how are you",
        "name=balayogesh",
        "quantity=3",
        "filter=available",
        "department=information technology",
        "course=computer science",
        "order_id=ORD12345",
        "payment_status=completed",
        "feedback=good service",
        "keyword=web development"
    ],

    "sqli": [
        "' OR '1'='1",
        "' OR 1=1 --",
        "admin' --",
        "' UNION SELECT username,password FROM users --",
        "1' AND '1'='1",
        "' OR 'a'='a",
        "1 UNION SELECT NULL,NULL",
        "'; DROP TABLE users; --",
        "1' ORDER BY 5 --",
        "' OR 1=1#",
        "admin' OR '1'='1' --",
        "1 AND SLEEP(5)",
        "'; SELECT * FROM users; --",
        "1' UNION SELECT database() --",
        "' OR EXISTS(SELECT * FROM users) --",
        "1 AND 1=1",
        "' HAVING 1=1 --",
        "1' AND ASCII('a')=97 --",
        "1; WAITFOR DELAY '0:0:5'",
        "' OR username IS NOT NULL --"
    ],

    "xss": [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<svg onload=alert(1)>",
        "javascript:alert(1)",
        "<iframe src=javascript:alert(1)>",
        "<body onload=alert(1)>",
        "<input onfocus=alert(1) autofocus>",
        "<video onerror=alert(1)>",
        "<object data=javascript:alert(1)>",
        "<script>document.cookie</script>",
        "<div onclick=alert(1)>click</div>",
        "<svg><script>alert(1)</script></svg>",
        "<a href=javascript:alert(1)>click</a>",
        "<img src=x onerror=prompt(1)>",
        "<details open ontoggle=alert(1)>",
        "<marquee onstart=alert(1)>",
        "<button onclick=alert(1)>click</button>",
        "<script>confirm(document.domain)</script>",
        "<audio onerror=alert(1)>",
        "<form onsubmit=alert(1)>"
    ],

    
"path_traversal": [
    "../../etc/passwd",
    "../../../etc/shadow",
    "../../../../etc/hosts",
    "../../etc/group",
    "../../var/www/config.php",
    "..%5c..%5cwindows%5cwin.ini",
    "%252e%252e%252fetc%252fpasswd",
    "../../windows/win.ini",
    "../../../boot.ini",
    "..%2f..%2f..%2fconfig",
    "../../var/log/auth.log",
    "../../../../etc/hostname",
    "..%5c..%5cwindows%5csystem.ini",
    "/download?file=../../secret.txt",
    "../../database/config.yml",
    "../../../home/user/.ssh/id_rsa",
    "..%2fprivate%2fkey",
    "%2e%2e%5cwindows%5cwin.ini",
    "../../application/.env",
    "../../../etc/cron.d"
],

    "command_injection": [
        "cat /etc/passwd",
        "id; whoami",
        "127.0.0.1 && whoami",
        "test | cat /etc/hosts",
        "hello; uname -a",
        "$(whoami)",
        "`id`",
        "ping 127.0.0.1; id",
        "test && ls -la",
        "127.0.0.1 || whoami",
        "echo test; hostname",
        "curl example.com; id",
        "test; pwd",
        "sleep 5 && whoami",
        "echo $(id)",
        "test | uname",
        "mkdir test; ls",
        "chmod 777 file; id",
        "wget example.com; whoami",
        "printf test; hostname"
    ],

    "crlf": [
        "hello%0d%0aSet-Cookie:admin=true",
        "test%0aLocation:https://example.com",
        "value%0d%0aX-Injected:yes",
        "hello%0d%0aContent-Type:text/html",
        "test%0d%0aSet-Cookie:session=123",
        "value%0aX-Test:injected",
        "input%0d%0aLocation:/admin",
        "hello%0aSet-Cookie:role=admin",
        "test%0d%0aX-Forwarded-For:127.0.0.1",
        "value%0d%0aContent-Type:text/plain",
        "hello\r\nSet-Cookie:admin=true",
        "test\r\nLocation:/login",
        "value\r\nX-Injected:yes",
        "input\r\nSet-Cookie:session=abc",
        "hello\r\nContent-Type:text/html",
        "test\r\nX-Test:injected",
        "value\r\nLocation:/admin",
        "hello\r\nX-Forwarded-For:127.0.0.1",
        "input\r\nSet-Cookie:role=admin",
        "test\r\nContent-Type:text/plain"
    ]
}


# ==========================================
# 3. BUILD REQUEST RECORDS
# ==========================================

records = []

for category, payloads in samples.items():

    for index, payload in enumerate(payloads):

        # Alternate between GET and POST
        if index < 10:
            method = "GET"
            parameter = f"input{index + 1}"
            query_string = f"{parameter}={quote(payload, safe='')}"
            body = ""
            content_type = ""

            # Flask URL-decodes query values.
            ml_payload = unquote(payload)

        else:
            method = "POST"
            query_string = ""
            body = payload
            content_type = "text/plain"

            ml_payload = body

        path = "/test"

        headers = {
            "User-Agent": "WAF-Extended-Test",
            "X-Test-Request": str(index + 1)
        }

        if content_type:
            headers["Content-Type"] = content_type

        # Approximate collect_ml_data() input.
        combined_text = f"{ml_payload} {path} {method}"

        # Apply URL decoding and normalization.
        normalized_text = combined_text

        for _ in range(5):
            decoded = unquote(normalized_text)

            if decoded == normalized_text:
                break

            normalized_text = decoded

        normalized_text = unescape(normalized_text).lower()

        records.append({
            "method": method,
            "path": path,
            "query_string": query_string,
            "body": body,
            "content_type": content_type,
            "headers": json.dumps(headers),
            "category": category,
            "label": 0 if category == "normal" else 1,
            "text": normalized_text
        })


# ==========================================
# 4. VALIDATE DATASET
# ==========================================

if len(records) != 120:
    raise ValueError(
        f"Expected 120 samples, got {len(records)}"
    )

# Check duplicate samples.
texts = [record["text"] for record in records]

if len(texts) != len(set(texts)):

    print("\nDuplicate samples detected:")

    seen = set()

    for record in records:

        if record["text"] in seen:
            print(record["category"], ":", record["text"])

        else:
            seen.add(record["text"])

    raise ValueError("Duplicate test samples found!")

print("\nNo duplicate samples found.")

# Shuffle records reproducibly.
random.Random(42).shuffle(records)


# ==========================================
# 5. SAVE CSV
# ==========================================

fieldnames = [
    "method",
    "path",
    "query_string",
    "body",
    "content_type",
    "headers",
    "category",
    "label",
    "text"
]

with open(
    OUTPUT_FILE,
    "w",
    newline="",
    encoding="utf-8"
) as file:

    writer = csv.DictWriter(
        file,
        fieldnames=fieldnames
    )

    writer.writeheader()
    writer.writerows(records)


# ==========================================
# 6. DISPLAY SUMMARY
# ==========================================

print("\n===== EXTENDED TEST DATASET =====")

print("Total samples:", len(records))
print("Unique samples:", len(set(
    record["text"] for record in records
)))

print("\nCategory distribution:")

for category in samples:

    count = sum(
        1 for record in records
        if record["category"] == category
    )

    print(f"{category}: {count}")


normal_count = sum(
    record["label"] == 0 for record in records
)

malicious_count = sum(
    record["label"] == 1 for record in records
)

print("\nLabel distribution:")
print("Normal:", normal_count)
print("Malicious:", malicious_count)

print("\nSaved successfully:")
print(OUTPUT_FILE)
