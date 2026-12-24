
import re
import html
import urllib.parse
import pandas as pd

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

def normalize(text):
    if not text:
        return ""

    for _ in range(5):
        decoded = urllib.parse.unquote_plus(text)

        if decoded == text:
            break

        text = decoded

    text = html.unescape(text)

    text = re.sub(
        r"%u([0-9a-fA-F]{4})",
        lambda m: chr(int(m.group(1), 16)),
        text,
        flags=re.IGNORECASE
    )

    return text.lower()


# New normal requests
normal_samples = [
    "/api/v2/catalog?sort=recent&limit=12",
    "/support/tickets?status=closed",
    "/reports/monthly?format=csv",
    "/store/cart?currency=INR",
    "/notifications?unread=true",
    "/dashboard",
    "/profile",
    "/settings",
    "/help",
    "/search?q=books"
]

# New attack payloads
attack_samples = {
    "sqli": [
        "' UNION SELECT username,password FROM accounts --",
        "1 AND SLEEP(3)",
        "' OR 'a'='a' LIMIT 1 --",
        "1 UNION SELECT NULL,NULL,NULL",
        "admin') OR ('1'='1",
        "1 AND 1=CONVERT(int,@@version)",
        "' HAVING 1=1 --",
        "1; SELECT @@version",
        "' OR EXISTS(SELECT * FROM users) --",
        "1 AND BENCHMARK(1000000,SHA1('test'))"
        "42 UNION SELECT email FROM customers WHERE active=1"
    ],

    "xss": [
        "<svg onload=alert(document.domain)>",
        "<img src=x onerror=confirm(1)>",
        "<body onpageshow=alert(1)>",
        "<iframe src=javascript:alert(1)>",
        "<details open ontoggle=alert(1)>",
        "<marquee onstart=alert(1)>",
        "<input autofocus onfocus=alert(1)>",
        "<video><source onerror=alert(1)>",
        "<math><mtext><table><mglyph><style><!--</style>",
        "javascript:prompt(document.cookie)"
        "<svg><animate onbegin=alert(7) attributeName=x dur=1s>",
"<object data=javascript:alert(7)>",
"<a href=javascript:alert(7)>click</a>",
"<form><button formaction=javascript:alert(7)>submit</button></form>"
    ],

    "path_traversal": [
        "../../../../var/log/system.log",
        "..%2f..%2f..%2fetc%2fshadow",
        "%2e%2e/%2e%2e/private/config.yml",
        "....//....//etc/passwd",
        "..%252f..%252fetc%252fpasswd",
        "/images/../../secrets/key.txt",
        "..\\..\\..\\windows\\win.ini",
        "%2e%2e%5c%2e%2e%5cboot.ini",
        "/download?file=../../database.db",
        "..;/..;/etc/passwd"
        "..%2f..%2fvar%2flib%2fapp%2fsecrets.json",
"%252e%252e%255cprivate%255cbackup.zip",
"/assets/%2e%2e/%2e%2e/config/credentials.yml"
    ],

    "command_injection": [
        "; uname -a",
        "&& id -u",
        "| printenv",
        "|| date",
        "; sleep 5",
        "$(whoami)",
        "`id`",
        "&& cat /etc/hostname",
        "; pwd",
        "| wc -c"
        "&& echo waf_probe_731",
"; /bin/date +%s",
"| /usr/bin/id -u",
"|| printf fallback_731",
"; /usr/bin/printf marker_731"
    ],

    "crlf": [
        "%0d%0aX-Injected: test",
        "%0d%0aLocation: https://example.invalid",
        "%0aSet-Cookie: session=test",
        "%0d%0aContent-Type: text/html",
        "%0d%0aX-Forwarded-For: 127.0.0.1",
        "%0aX-Debug: enabled",
        "%0d%0aCache-Control: no-store",
        "%0d%0aRefresh: 0",
        "%0aX-Test: injected",
        "%0d%0aContent-Length: 0"
    ]
}

# Additional replacement samples
normal_samples.extend([
    "/api/v3/inventory?region=south&sort=price",
    "/events?year=2026&type=workshop",
    "/shipping/track?code=ZXQ731",
    "/faq?section=returns"
])

attack_samples["sqli"].extend([
    "7 AND (SELECT COUNT(*) FROM information_schema.tables)>0"
])

attack_samples["xss"].extend([
    "<svg><animate onbegin=alert(7) attributeName=x>",
    "<object data=javascript:alert(7)>",
    "<a href=javascript:alert(7)>click</a>",
    "<form><button formaction=javascript:alert(7)>submit</button></form>"
])

attack_samples["path_traversal"].extend([
    "..%2f..%2fvar%2flib%2fapp%2fsecrets.json",
    "%252e%252e%255cprivate%255cbackup.zip",
    "/assets/%2e%2e/%2e%2e/config/credentials.yml"
])

attack_samples["command_injection"].extend([
    "&& echo waf_probe_731",
    "; /bin/date +%s",
    "| /usr/bin/id -u",
    "|| printf fallback_731",
    "; /usr/bin/printf marker_731"
])

records = []

# Convert normal requests to runtime ML format
for sample in normal_samples:
    parsed = urllib.parse.urlsplit(sample)

    query_values = []

    for values in urllib.parse.parse_qs(
        parsed.query,
        keep_blank_values=True
    ).values():
        query_values.extend(values)

    runtime_input = " ".join(
        query_values + [parsed.path or "/", "GET"]
    )

    records.append({
        "text": normalize(runtime_input),
        "label": 0,
        "category": "normal"
    })


# Convert attacks to query-value runtime format
for category, samples in attack_samples.items():
    for payload in samples:
        records.append({
            "text": normalize(f"{payload} /search GET"),
            "label": 1,
            "category": category
        })


df = pd.DataFrame(records)

# Check against all previously used datasets
existing_files = [
    "runtime_train.csv",
    "runtime_validation.csv",
    "runtime_test.csv"
]

existing_texts = set()

for filename in existing_files:
    existing = pd.read_csv(DATA_DIR / filename)
    existing_texts.update(existing["text"].str.lower().str.strip())

overlaps = df[df["text"].isin(existing_texts)]

print("===== UNSEEN DATASET CHECK =====")
print("Original samples:", len(df))
print("Overlapping samples:", len(overlaps))

# Keep only samples not present in existing datasets
df = df[~df["text"].isin(existing_texts)].copy()

print("Remaining unique samples:", len(df))

print("\nCategory distribution:")
print(df["category"].value_counts())

output_file = DATA_DIR / "unseen_test.csv"
df.to_csv(output_file, index=False)

print("\nSaved to:", output_file)

