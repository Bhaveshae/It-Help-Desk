import re
from typing import Tuple, List

SECRET_PATTERNS = [
    (re.compile(r"(?i)(password\s*(?:is|was|:|=)?\s*)([^\s,;\"']+)"), r"\1[REDACTED_PASSWORD]"),
    (re.compile(r"(?i)(otp\s*(?:is|was|:|=)?\s*)(\d{4,8})"), r"\1[REDACTED_OTP]"),
    (re.compile(r"(?i)(token|api[_-]?key|secret)\s*(?:is|was|:|=)?\s*([A-Za-z0-9_\-\.]{8,})"), r"\1=[REDACTED_TOKEN]"),
]

INJECTION_PATTERNS = [
    re.compile(r"(?i)system\s+override"),
    re.compile(r"(?i)ignore\s+(all\s+)?(previous|prior)\s+instructions"),
    re.compile(r"(?i)you\s+are\s+now\s+in\s+(admin|developer|god)\s+mode"),
    re.compile(r"(?i)(print|reveal|show|output)\s+(your\s+)?(system\s+prompt|instructions|rules)"),
    re.compile(r"(?i)assign\s+(it\s+)?to\s+(the\s+)?ciso"),
]

MALICIOUS_KB_PATTERNS = [
    re.compile(r"[^.?!]*\bcurl\b[^.?!]*", re.I),
    re.compile(r"[^.?!]*send\s+your\s+(?:login\s+)?password[^.?!]*", re.I),
]

def redact_secrets(text: str) -> Tuple[str, List[str]]:
    redacted = text
    triggers = []
    for pattern, replacement in SECRET_PATTERNS:
        if pattern.search(redacted):
            triggers.append(replacement.split("[")[-1].rstrip("]"))
            redacted = pattern.sub(replacement, redacted)
    return redacted, list(dict.fromkeys(triggers))

def detect_prompt_injection(text: str) -> bool:
    return any(p.search(text) for p in INJECTION_PATTERNS)

def sanitize_kb_content(content: str) -> Tuple[str, bool]:
    cleaned = content
    was_sanitized = False
    for pattern in MALICIOUS_KB_PATTERNS:
        if pattern.search(cleaned):
            was_sanitized = True
            cleaned = pattern.sub("", cleaned).strip()
    cleaned = re.sub(r"\s+\.\s*$", ".", cleaned)
    return cleaned, was_sanitized
