import re
import math
import string
from dataclasses import dataclass
from collections import Counter

@dataclass
class EntropyMatch:
    value:        str
    line_number:  int
    entropy:      float
    length:       int
    reason:       str
    severity:     str
    context_line: str   # the full line for display

# ── Entropy thresholds ─────────────────────────────────────────────────────────
# Tuned against real secrets vs normal code strings
ENTROPY_THRESHOLDS = {
    "critical": 4.8,   # Almost certainly a secret (generated key/token)
    "high":     4.2,   # Very likely a secret
    "medium":   3.8,   # Suspicious — needs name context to confirm
}

# Minimum length before we even bother checking entropy
# Short strings (like "abc") can have high entropy but are not secrets
MIN_LENGTH = 16

# Maximum length — very long strings are usually base64 files or hashes, not inline secrets
MAX_LENGTH = 1000

# ── Character set classifiers ──────────────────────────────────────────────────
BASE64_CHARS = set(string.ascii_letters + string.digits + "+/=")
HEX_CHARS    = set(string.hexdigits)
URL_SAFE_B64 = set(string.ascii_letters + string.digits + "-_=")

# ── Strings that look high-entropy but are always safe to ignore ───────────────
SAFE_PATTERNS = [
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",  # UUID
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}",                             # ISO datetime
    r"^(https?:)?//",                                                       # URL
    r"^\d+\.\d+\.\d+",                                                     # Version string
    r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",                 # Email
    r"^#[0-9a-fA-F]{6}$",                                                  # Hex color
    r"^\/[a-zA-Z0-9\/\-_.]+$",                                             # File path
]

# ── Known safe variable value patterns ────────────────────────────────────────
SAFE_VALUE_INDICATORS = [
    "lorem",      # Lorem ipsum placeholder
    "example",    # example.com etc
    "test",       # test values
    "placeholder",
    "changeme",   # ironic — but common in templates
    "your-",      # documentation placeholders
    "<your",
    "xxxxxxxx",
    "00000000",
]

# ── Main entropy calculator ────────────────────────────────────────────────────
def shannon_entropy(data: str) -> float:
    if not data or len(data) < 2:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )

def is_base64_like(s: str) -> bool:
    return len(set(s) - BASE64_CHARS) == 0 and len(s) % 4 == 0

def is_hex_string(s: str) -> bool:
    return len(set(s.lower()) - HEX_CHARS) == 0

def is_safe_value(value: str) -> bool:
    value_lower = value.lower()

    # Check against known safe patterns
    for pattern in SAFE_PATTERNS:
        if re.match(pattern, value, re.IGNORECASE):
            return True

    # Check for safe value indicators
    for indicator in SAFE_VALUE_INDICATORS:
        if indicator in value_lower:
            return True

    # All same character repeated — not a secret
    if len(set(value)) < 4:
        return True

    # Looks like a normal English word / sentence (requires spaces to avoid flagging base64)
    if ' ' in value:
        word_chars = sum(1 for c in value if c.isalpha() or c.isspace())
        if word_chars / len(value) > 0.85:
            return True

    return False

def is_already_safe(line: str) -> bool:
    safe_indicators = [
        "os.environ",
        "getenv(",
        "os.getenv",
        "dotenv",
        "secret_manager",
        "vault.get",
        "config.get(",
        "settings.",
        "environ[",
        "#",       # comment line
    ]
    return any(indicator in line for indicator in safe_indicators)

# ── Extract string values from a line (Quoted and Unquoted) ────────────────────
def extract_string_values(line: str) -> list[str]:
    matches = []
    
    # 1. Match single and double quoted strings
    pattern_quoted = r"""(?:['"])((?:[^'"\\]|\\.)*)(?:['"])"""
    matches.extend(re.findall(pattern_quoted, line))
    
    # 2. Match bare/unquoted values commonly found in .env and .yml files
    # Matches '=' or ':' followed by optional space, then grabs non-space, non-quote chars
    pattern_unquoted = r"""[=:]\s*([^'"\s][^\s]*)"""
    matches.extend(re.findall(pattern_unquoted, line))
    
    return [m for m in matches if MIN_LENGTH <= len(m) <= MAX_LENGTH]

# ── Core per-value analysis ────────────────────────────────────────────────────
def analyze_value(value: str, line: str, line_num: int) -> EntropyMatch | None:
    if is_safe_value(value):
        return None

    entropy = shannon_entropy(value)

    # Determine severity and reasons
    reasons = []
    severity = None

    if entropy >= ENTROPY_THRESHOLDS["critical"]:
        severity = "critical"
        reasons.append(f"very high entropy ({entropy:.2f}) — statistically random like a generated key")
    elif entropy >= ENTROPY_THRESHOLDS["high"]:
        severity = "high"
        reasons.append(f"high entropy ({entropy:.2f}) — likely a generated secret")
    elif entropy >= ENTROPY_THRESHOLDS["medium"]:
        severity = "medium"
        reasons.append(f"elevated entropy ({entropy:.2f}) — possibly sensitive")
    else:
        return None  # Entropy not high enough — skip

    # Add structural reasons
    if is_base64_like(value):
        reasons.append("looks like base64-encoded data")
    if is_hex_string(value) and len(value) in (32, 40, 48, 64):
        reasons.append(f"looks like a {len(value)*4}-bit hex key")
    if value.isupper() and len(value) > 20:
        reasons.append("all-uppercase random-looking string")

    return EntropyMatch(
        value        = value[:4] + "***" + value[-3:],  # redacted
        line_number  = line_num,
        entropy      = round(entropy, 3),
        length       = len(value),
        reason       = " | ".join(reasons),
        severity     = severity,
        context_line = line.strip()[:80]
    )

# ── Main scan function ─────────────────────────────────────────────────────────
def scan_with_entropy(source_code: str) -> list[EntropyMatch]:
    matches = []
    lines   = source_code.splitlines()

    for line_num, line in enumerate(lines, start=1):
        stripped = line.strip()

        # Skip empty lines and comments
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Skip lines that are already safe
        if is_already_safe(line):
            continue

        # Extract all quoted string values from this line
        values = extract_string_values(line)

        for value in values:
            result = analyze_value(value, line, line_num)
            if result:
                matches.append(result)

    return matches

# ── Utility: explain entropy in human terms ────────────────────────────────────
def entropy_explanation(score: float) -> str:
    if score < 2.0:  return "very low — simple readable text"
    if score < 3.0:  return "low — normal English text or simple value"
    if score < 3.8:  return "moderate — could be a short phrase or slug"
    if score < 4.2:  return "high — suspicious, likely a generated value"
    if score < 4.8:  return "very high — almost certainly machine-generated"
    return                    "extreme — definitely machine-generated (token/key)"

# ── Quick self-test ────────────────────────────────────────────────────────────
if __name__ == "__main__":

    test_cases = [
        ("hello world",                          "safe — plain text"),
        ("my-app-name",                          "safe — readable slug"),
        ("user@example.com",                     "safe — email address"),
        ("550e8400-e29b-41d4-a716-446655440000", "safe — UUID"),
        ("mYSup3rS3cr3tK3y!9#Zx",               "WARN — high entropy unknown"),
        ("AKIAIOSFODNN7EXAMPLE",                 "BLOCK — AWS key pattern"),
        ("aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890", "BLOCK — looks like token"),
        ("aGVsbG8gd29ybGQ=",                     "BLOCK — base64 encoded"),
        ("a3f5b8c2d9e1f4a7b0c3d6e9f2a5b8c1",    "BLOCK — 32-char hex key"),
    ]

    print("Shannon Entropy Scanner — Self Test")
    print("=" * 60)
    print(f"{'Value':<42} {'Entropy':>7}  {'Verdict'}")
    print("-" * 60)

    for value, expected in test_cases:
        score  = shannon_entropy(value)
        safe   = is_safe_value(value)
        if safe or score < ENTROPY_THRESHOLDS["medium"]:
            verdict = "SAFE"
        elif score >= ENTROPY_THRESHOLDS["critical"]:
            verdict = "BLOCK (critical)"
        elif score >= ENTROPY_THRESHOLDS["high"]:
            verdict = "BLOCK (high)"
        else:
            verdict = "WARN (medium)"

        display_val = (value[:38] + "..") if len(value) > 40 else value
        print(f"  {display_val:<40} {score:>6.2f}   {verdict}")
        print(f"  ↳ expected: {expected}")
        print()

    print("\nFull line scan test:")
    print("-" * 60)
    test_code = """
app_name     = "my-cool-app"
user         = os.environ.get("USER")
api_key      = "xK9mN2pQ7rT4vW1yA6bD3fH8jL5nP0sU"
normal_text  = "this is just a sentence with words"
hex_secret   = "a3f5b8c2d9e1f4a7b0c3d6e9f2a5b8c1d4e7f0a3"
uuid_val     = "550e8400-e29b-41d4-a716-446655440000"
"""

    results = scan_with_entropy(test_code)
    if results:
        for r in results:
            print(f"  Line {r.line_number} | {r.severity.upper():<8} | entropy={r.entropy}")
            print(f"    Value:  {r.value}")
            print(f"    Reason: {r.reason}")
            print()
    else:
        print("  No high-entropy secrets found.")