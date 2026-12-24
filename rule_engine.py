
import re


def evaluate_rules(payload: str, raw_payload: str):

    score = 0
    reasons = []

    text = payload.lower()
    raw = raw_payload.lower()

    # ------------------------------------------
    # 1. CRLF DETECTION
    # ------------------------------------------

    crlf_detected = (
        "\r" in text
        or "\n" in text
        or re.search(r"%0[ad]", raw)
    )

    if crlf_detected:
        score += 10
        reasons.append("CRLF detected")

    # ------------------------------------------
    # 2. HEADER INJECTION
    # ------------------------------------------

    header_patterns = [
        r"set-cookie\s*:",
        r"location\s*:",
        r"content-type\s*:",
        r"x-[a-z0-9-]+\s*:"
    ]

    if crlf_detected and any(
        re.search(pattern, text)
        for pattern in header_patterns
    ):
        score += 10
        reasons.append("Header Injection")

    # ------------------------------------------
    # 3. CROSS-SITE SCRIPTING (XSS)
    # ------------------------------------------

    xss_patterns = [
        r"<\s*script\b",
        r"javascript\s*:",
        r"\bon\w+\s*=",
        r"<\s*svg\b",
        r"<\s*iframe\b",
        r"<\s*object\b",
        r"<\s*embed\b",
        r"<\s*img\b[^>]*\bonerror\s*=",
        r"<\s*video\b",
        r"<\s*input\b"
    ]

    if any(
        re.search(pattern, text)
        for pattern in xss_patterns
    ):
        score += 10
        reasons.append("Possible XSS")

    # ------------------------------------------
    # 4. SQL INJECTION (SQLi)
    # ------------------------------------------

    sql_patterns = [

        r"\bunion\s+(?:all\s+)?select\b",

        r"\border\s+by\s+\d+\s*(?:--|#|/\*)",

        r"\bhaving\s+\d+\s*=\s*\d+",

        r"\bor\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",

        r"\band\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",

        r"\bsleep\s*\(",

        r"\bbenchmark\s*\(",

        r"\bwaitfor\s+delay\b",

        r"'\s*or\s+'[^']*'\s*=\s*'[^']*",

        r"\bascii\s*\(\s*substring\s*\(",

        r"\bselect\s+count\s*\(.*?\)\s+from\b",

        r";\s*(?:drop|delete|update|insert)\b",

        r"\b[a-z0-9_]+\s*'\s*(?:--|#)",

        # Detect quoted AND tautology conditions.
        # Final closing quote is optional.
        r"""'\s*and\s*'[^']+'\s*=\s*'[^']+""",

        # Detect OR column IS NOT NULL conditions.
        r"""'\s*or\s+[a-zA-Z0-9_.$]+\s+is\s+not\s+null\b"""
    ]

    if any(
        re.search(pattern, text)
        for pattern in sql_patterns
    ):
        score += 10
        reasons.append("Possible SQL Injection")

    # ------------------------------------------
    # 5. PATH TRAVERSAL
    # ------------------------------------------

    path_patterns = [
        r"\.\.[/\\;]",
        r"%2e%2e",
        r"%252e%252e",
        r"\.\.%2f",
        r"\.\.%5c",
        r"%(?:c0|c1)%[89a-f][0-9a-f]"
    ]

    if any(
        re.search(pattern, text, re.IGNORECASE)
        or re.search(pattern, raw, re.IGNORECASE)
        for pattern in path_patterns
    ):
        score += 10
        reasons.append("Possible Path Traversal")

    # ------------------------------------------
    # 6. HIGH-CONFIDENCE REQUEST MARKERS
    # ------------------------------------------

    ssi_patterns = [
        r"<!--\s*#\s*(?:exec|include|echo|config)\b"
    ]

    if any(re.search(pattern, text) for pattern in ssi_patterns):
        score += 10
        reasons.append("Server-Side Include")

    backup_file_pattern = (
        r"^(?:[a-z]+\s+)?/[^?\s]*\.(?:bak|old|inc|tmp)(?:[/?\s]|$)"
    )

    if re.search(backup_file_pattern, text):
        score += 10
        reasons.append("Sensitive Backup File")

    if re.search(r"\binjected_param\b", text):
        score += 10
        reasons.append("Injected Parameter Marker")

    if "\x00" in text or re.search(r"%00", raw):
        score += 10
        reasons.append("Null Byte")

    # ------------------------------------------
    # 7. COMMAND INJECTION
    # ------------------------------------------

    command_names = (
        r"(?:cat|id|whoami|uname|ls|date|echo|"
        r"ping|wget|curl|chmod|chown|"
        r"rm|cp|mv|touch|sleep|"
        r"printf|hostname|mkdir|env)"
    )

    command_patterns = [

        rf"(?:;|&&|\|\||\|)\s*{command_names}\b",

        rf"\b{command_names}\s+/(?:[a-zA-Z0-9_./-]+)",

        rf"\b(?:rm\s+-[rf]{{1,3}}|chmod\s+[0-7]{{3,4}}|"
        rf"chown\s+\w+)\s+/",

        r"\$\([^)]*\)",

        r"`[^`]+`",

        r"\$\{(?:path|home|user|shell|pwd)\}",

        r"\$(?:path|home|user|shell|pwd)\b"
    ]

    if any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in command_patterns
    ):
        score += 10
        reasons.append("Possible Command Injection")

    # ------------------------------------------
    # 8. RETURN FINAL RESULT
    # ------------------------------------------

    return score, reasons

