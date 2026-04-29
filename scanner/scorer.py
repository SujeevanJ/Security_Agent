from dataclasses import dataclass, field
from typing import Optional
import subprocess
import tempfile
import json
import os
import sys

# Import our sibling scanners
sys.path.insert(0, os.path.dirname(__file__))
from patterns    import scan_with_patterns,  PatternMatch
from entropy     import scan_with_entropy,   EntropyMatch, shannon_entropy
from ast_scanner import scan_with_ast,       ASTFinding
from backend.language_detector import detect_language, get_capabilities, is_high_risk_file

# ── Severity levels (ranked) ───────────────────────────────────────────────────
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "safe": 0}

# ── Score thresholds → final verdict ──────────────────────────────────────────
VERDICT_BLOCK = 65    # Show as error in IDE, block git commit
VERDICT_WARN  = 35    # Show as warning in IDE, log to audit
# Below 35 → safe (no action)

@dataclass
class ScoredIssue:
    line_number:    int
    score:          int
    verdict:        str             # "block" | "warn" | "safe"
    severity:       str             # "critical" | "high" | "medium" | "low"
    variable_name:  str
    value_preview:  str
    reasons:        list[str]
    sources:        list[str]       # which scanners flagged this
    suggestion:     str
    context:        str
    issue_type:     str             # "secret" | "vulnerability" | "sensitive_data"

@dataclass
class ScanResult:
    file:           str
    language:       str
    total_score:    int
    verdict:        str             # overall: "block" | "warn" | "safe"
    issues:         list[ScoredIssue] = field(default_factory=list)
    bandit_findings: list[dict]    = field(default_factory=list)
    scan_duration_ms: float        = 0.0
    blocked:        bool           = False
    summary:        str            = ""

# ── Scoring weights ────────────────────────────────────────────────────────────
# Each scanner contributes points. Combined score → verdict.
WEIGHTS = {

    # Pattern scanner (regex) — highest confidence
    "pattern_critical": 80,
    "pattern_high":     60,
    "pattern_medium":   35,

    # Entropy scanner — high confidence for very high entropy
    "entropy_critical": 70,
    "entropy_high":     45,
    "entropy_medium":   20,

    # AST scanner — variable name + structure analysis
    "ast_critical":     55,
    "ast_high":         40,
    "ast_medium":       20,

    # Corroboration bonus — multiple scanners agree on same line
    "corroboration_bonus": 20,

    # Bandit findings
    "bandit_high":      50,
    "bandit_medium":    30,
    "bandit_low":       15,
}

# ── Line deduplication window ──────────────────────────────────────────────────
# Findings within this many lines of each other are merged
LINE_WINDOW = 0

# ── Bandit runner ──────────────────────────────────────────────────────────────
def run_bandit(source_code: str) -> list[dict]:
    """
    Runs Bandit on the source code and returns structured findings.
    Bandit is the only external scanner — rest is pure Python.
    """
    if not source_code.strip():
        return []

    findings = []
    tmp_path = None

    try:
        # Write code to temp file — bandit needs a file path
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False, encoding="utf-8"
        ) as tmp:
            tmp.write(source_code)
            tmp_path = tmp.name

        # Run bandit with JSON output
        result = subprocess.run(
            ["bandit", "-r", tmp_path, "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=30
        )

        if result.stdout:
            data = json.loads(result.stdout)
            for item in data.get("results", []):
                findings.append({
                    "line_number":  item.get("line_number", 0),
                    "test_id":      item.get("test_id", ""),
                    "test_name":    item.get("test_name", ""),
                    "issue_text":   item.get("issue_text", ""),
                    "severity":     item.get("issue_severity", "low").lower(),
                    "confidence":   item.get("issue_confidence", "low").lower(),
                    "code":         item.get("code", ""),
                    "source":       "bandit"
                })

    except FileNotFoundError:
        # Bandit not installed — skip silently, other scanners still run
        pass
    except subprocess.TimeoutExpired:
        pass
    except json.JSONDecodeError:
        pass
    except Exception:
        pass
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)

    return findings

# ── Merge findings by line number ──────────────────────────────────────────────
def group_by_line(
    pattern_matches: list[PatternMatch],
    entropy_matches: list[EntropyMatch],
    ast_findings:    list[ASTFinding],
    bandit_findings: list[dict]
) -> dict[int, dict]:
    """
    Group all scanner results by line number (with a merge window).
    Returns dict: line_number → {sources, pattern, entropy, ast, bandit}
    """
    groups: dict[int, dict] = {}

    def find_or_create(line_num: int) -> dict:
        # Check if a nearby group exists (within LINE_WINDOW)
        for existing_line in groups:
            if abs(existing_line - line_num) <= LINE_WINDOW:
                return groups[existing_line]
        groups[line_num] = {"patterns": [], "entropy": [], "ast": [], "bandit": []}
        return groups[line_num]

    for m in pattern_matches:
        find_or_create(m.line_number)["patterns"].append(m)

    for m in entropy_matches:
        find_or_create(m.line_number)["entropy"].append(m)

    for m in ast_findings:
        find_or_create(m.line_number)["ast"].append(m)

    for m in bandit_findings:
        find_or_create(m["line_number"])["bandit"].append(m)

    return groups


# ✅ New — check what kind of issue bandit actually found
BANDIT_VULNERABILITY_TESTS = {
    "B102",  # exec used
    "B103",  # setting file permissions
    "B104",  # binding to all interfaces
    "B105",  # hardcoded_password_string — this IS a secret not a vuln
    "B106",  # hardcoded_password_funcarg
    "B107",  # hardcoded_password_default
    "B201",  # flask debug true
    "B301",  # pickle usage
    "B302",  # marshal usage
    "B303",  # MD5/SHA1 use
    "B304",  # ciphers
    "B305",  # cipher modes
    "B306",  # mktemp
    "B307",  # eval used
    "B310",  # urllib
    "B311",  # random
    "B312",  # telnet
    "B313",  # xml
    "B314",  # xml
    "B315",  # xml
    "B316",  # xml
    "B317",  # xml
    "B318",  # xml
    "B319",  # xml
    "B320",  # xml
    "B321",  # FTP
    "B322",  # input() in Python 2
    "B323",  # unverified context
    "B324",  # hashlib
    "B325",  # tempnam
    "B401",  # import telnetlib
    "B402",  # import ftplib
    "B403",  # import pickle
    "B404",  # import subprocess
    "B405",  # import xml
    "B501",  # ssl bad version
    "B502",  # ssl bad defaults
    "B503",  # ssl bad defaults
    "B504",  # ssl bad defaults
    "B505",  # weak crypto key
    "B506",  # yaml load
    "B507",  # ssh no host key
    "B601",  # shell injection
    "B602",  # subprocess popen
    "B603",  # subprocess without shell
    "B604",  # function call with shell
    "B605",  # start process with shell
    "B606",  # start process with no shell
    "B607",  # start process with partial path
    "B608",  # hardcoded sql
    "B609",  # wildcard injection
    "B610",  # django extra used
    "B611",  # django rawsql used
    "B701",  # jinja2 autoescape false
    "B702",  # use of mako
    "B703",  # django mark safe
}

# Bandit test IDs that are actually SECRETS not code vulnerabilities
BANDIT_SECRET_TESTS = {"B105", "B106", "B107"}

def determine_issue_type(sources: list[str], bandit_findings: list[dict]) -> str:
    """
    Properly classifies whether an issue is a secret or a vulnerability.
    """
    has_pattern  = "pattern_scanner" in sources
    has_ast      = "ast_scanner" in sources
    has_entropy  = "entropy_scanner" in sources
    has_bandit   = "bandit" in sources

    # If pattern/entropy/ast flagged it → it's a secret
    if has_pattern or has_entropy:
        return "secret"

    # If only bandit flagged it — check what kind
    if has_bandit:
        # These bandit tests are about hardcoded passwords = secrets
        for finding in bandit_findings:
            test_id = finding.get("test_id", "")
            if test_id in BANDIT_SECRET_TESTS:
                return "secret"
        # Everything else from bandit = code vulnerability
        return "vulnerability"

    # AST alone = secret (variable name signal)
    if has_ast:
        return "secret"

    return "secret"  # safe default

# ── Score a single line group ──────────────────────────────────────────────────
def score_group(line_num: int, group: dict) -> Optional[ScoredIssue]:
    score   = 0
    reasons = []
    sources = []
    variable_name  = "unknown"
    value_preview  = "***"
    suggestion     = "Move hardcoded value to environment variable"
    context        = "unknown location"
    severity_votes = []

    # ── Pattern scanner contribution ──────────────────────────────────────────
    for p in group["patterns"]:
        weight = WEIGHTS.get(f"pattern_{p.severity}", 0)
        score += weight
        reasons.append(f"[regex] {p.description}")
        sources.append("pattern_scanner")
        severity_votes.append(p.severity)
        suggestion    = p.suggestion
        value_preview = p.matched_value

    # ── Entropy scanner contribution ───────────────────────────────────────────
    for e in group["entropy"]:
        weight = WEIGHTS.get(f"entropy_{e.severity}", 0)
        score += weight
        reasons.append(f"[entropy] {e.reason}")
        sources.append("entropy_scanner")
        severity_votes.append(e.severity)
        if value_preview == "***":
            value_preview = e.value

    # ── AST scanner contribution ───────────────────────────────────────────────
    for a in group["ast"]:
        weight = WEIGHTS.get(f"ast_{a.severity}", 0)
        score += weight
        reasons.append(f"[ast] {a.reason}")
        sources.append("ast_scanner")
        severity_votes.append(a.severity)
        variable_name = a.variable_name
        context       = a.context
        if value_preview == "***":
            value_preview = a.value_preview
        if a.severity in ("critical", "high"):
            suggestion = f"Replace '{variable_name}' value with: os.environ.get('{variable_name.upper()}')"

    # ── Bandit contribution ────────────────────────────────────────────────────
    for b in group["bandit"]:
        weight = WEIGHTS.get(f"bandit_{b['severity']}", 0)
        score += weight
        reasons.append(f"[bandit] {b['test_name']}: {b['issue_text']}")
        sources.append("bandit")
        severity_votes.append(b["severity"])

    # ── Corroboration bonus ────────────────────────────────────────────────────
    unique_sources = len(set(sources))
    if unique_sources >= 2:
        bonus = WEIGHTS["corroboration_bonus"] * (unique_sources - 1)
        score += bonus
        reasons.append(f"[corroboration] {unique_sources} independent scanners agree on this line (+{bonus} pts)")

    # Nothing flagged this line
    if score == 0:
        return None

    # ── Determine overall severity from votes ──────────────────────────────────
    if severity_votes:
        severity = max(severity_votes, key=lambda s: SEVERITY_RANK.get(s, 0))
    else:
        severity = "medium"

    # ── Determine verdict from score ───────────────────────────────────────────
    if score >= VERDICT_BLOCK:
        verdict = "block"
    elif score >= VERDICT_WARN:
        verdict = "warn"
    else:
        verdict = "safe"

    # Clamp score to 100
    score = min(score, 100)

    return ScoredIssue(
    line_number   = line_num,
    score         = score,
    verdict       = verdict,
    severity      = severity,
    variable_name = variable_name,
    value_preview = value_preview,
    reasons       = list(dict.fromkeys(reasons)),
    sources       = list(set(sources)),
    suggestion    = suggestion,
    context       = context,
    issue_type    = determine_issue_type(list(set(sources)), group.get("bandit", []))
)

# ── Main unified scan function ─────────────────────────────────────────────────
def scan(source_code: str, filename: str = "code.py") -> ScanResult:
    import time
    start = time.time()

    # ── Step 1: Detect language and capabilities ───────────────────────────────
    language     = detect_language(filename)
    capabilities = get_capabilities(language)
    high_risk    = is_high_risk_file(filename)

    print(f"[Scanner] {filename} -> language: {language}")
    print(f"[Scanner] Running: {capabilities['description']}")

    # ── Step 2: Always run regex — works on all languages ─────────────────────
    pattern_matches = []
    if capabilities["regex"]:
        pattern_matches = scan_with_patterns(source_code)
        print(f"[Scanner] Regex: {len(pattern_matches)} matches")

    # ── Step 3: Always run entropy — works on all languages ───────────────────
    entropy_matches = []
    if capabilities["entropy"]:
        entropy_matches = scan_with_entropy(source_code)
        print(f"[Scanner] Entropy: {len(entropy_matches)} matches")

    # ── Step 4: AST scanner — Python only ─────────────────────────────────────
    ast_findings = []
    if capabilities["ast_scanner"]:
        ast_findings = scan_with_ast(source_code)
        print(f"[Scanner] AST: {len(ast_findings)} findings")

    # ── Step 5: Bandit — Python only ──────────────────────────────────────────
    bandit_findings = []
    if capabilities["bandit"]:
        bandit_findings = run_bandit(source_code)
        print(f"[Scanner] Bandit: {len(bandit_findings)} findings")

    # ── Step 6: Elevate severity for high-risk files ───────────────────────────
    # .env files, yaml configs etc — bump all findings up one severity level
    if high_risk:
        print(f"[Scanner] [!] High-risk file type - elevating severity")
        for m in pattern_matches:
            if m.severity == "high":   m.severity = "critical"
            if m.severity == "medium": m.severity = "high"

    # ── Step 7: Group and score everything ────────────────────────────────────
    groups = group_by_line(
        pattern_matches,
        entropy_matches,
        ast_findings,
        bandit_findings
    )

    scored_issues = []
    for line_num, group in sorted(groups.items()):
        issue = score_group(line_num, group)
        if issue and issue.verdict != "safe":
            scored_issues.append(issue)

    # ── Step 8: Overall verdict ────────────────────────────────────────────────
    if any(i.verdict == "block" for i in scored_issues):
        overall_verdict = "block"
    elif any(i.verdict == "warn" for i in scored_issues):
        overall_verdict = "warn"
    else:
        overall_verdict = "safe"

    total_score = max((i.score for i in scored_issues), default=0)
    duration_ms = round((time.time() - start) * 1000, 1)

    blocks = sum(1 for i in scored_issues if i.verdict == "block")
    warns  = sum(1 for i in scored_issues if i.verdict == "warn")
    summary_parts = []
    if blocks: summary_parts.append(f"{blocks} critical issue{'s' if blocks>1 else ''} must be fixed")
    if warns:  summary_parts.append(f"{warns} warning{'s' if warns>1 else ''} to review")
    summary = " | ".join(summary_parts) if summary_parts else "No issues found"

    return ScanResult(
        file             = filename,
        language         = language,           # ← now included in response
        total_score      = total_score,
        verdict          = overall_verdict,
        issues           = scored_issues,
        bandit_findings  = bandit_findings,
        scan_duration_ms = duration_ms,
        blocked          = overall_verdict == "block",
        summary          = summary
    )
# ── Pretty printer ─────────────────────────────────────────────────────────────
def print_scan_result(result: ScanResult):
    ICONS = {"block": "[BLOCK]", "warn": "[WARN] ", "safe": "[SAFE]"}
    SEV   = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW "}

    print(f"\n{'='*60}")
    print(f"  Security Scan: {result.file}")
    print(f"  Language: {result.language} | Duration: {result.scan_duration_ms}ms")
    print(f"{'='*60}")

    if not result.issues:
        print("  ✅ No security issues found.\n")
        return

    print(f"  {ICONS[result.verdict]}  {result.summary}")
    print(f"  Overall score: {result.total_score}/100\n")

    for issue in sorted(result.issues, key=lambda x: -x.score):
        icon = ICONS.get(issue.verdict, "?")
        sev  = SEV.get(issue.severity, "????")
        print(f"  {icon} Line {issue.line_number:>4} | {sev} | Score: {issue.score}/100")
        if issue.variable_name != "unknown":
            print(f"       Variable : {issue.variable_name}")
        print(f"       Value    : {issue.value_preview}")
        print(f"       Detected by: {', '.join(issue.sources)}")
        for reason in issue.reasons:
            print(f"       - {reason}")
        print(f"       Fix: {issue.suggestion}")
        print(f"       Context: {issue.context}")
        print()

    print(f"{'='*60}\n")

# ── Quick self-test ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    vulnerable_code = '''
import os
import subprocess

# ── Safe lines — should NOT be flagged ────────────────────────
app_name  = "my-cool-app"
db_url    = os.environ.get("DATABASE_URL")
user_name = "john"

# ── Should be flagged ──────────────────────────────────────────

# Pattern match (regex)
aws_key = "AKIAIOSFODNN7EXAMPLE"

# Entropy (high randomness)
internal_token = "xK9mN2pQ7rT4vW1yA6bD3fH8jL5nP0sU"

# AST (variable name signal)
jwt_secret = "my-company-secret-signing-key"

# All three agree (highest score expected)
password = "AKIAIOSFODNN7EXAMPLE"

# Dict key
config = {"secret_key": "django-insecure-aBcDeFgHiJkLmNoPqRsTuVwXyZ"}

# Bandit will also catch this (Python-specific)
user_input = input("Enter data: ")
result = subprocess.call(user_input, shell=True)

# Connection string
db = "postgres://admin:p@ssw0rd@prod-db.company.com:5432/myapp"
'''

    result = scan(vulnerable_code, filename="config.py")
    print_scan_result(result)

    # Machine-readable output summary
    print(f"Blocked: {result.blocked}")
    print(f"Issues:  {len(result.issues)}")
    print(f"Summary: {result.summary}")