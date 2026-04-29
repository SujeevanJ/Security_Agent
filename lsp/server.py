"""
lsp/server.py — pygls 1.3.1
Security Agent LSP with Expert Code Actions, RAG-driven review, and Impact Analysis.
"""

import sys
import os
import logging
import requests

# ── Path setup ─────────────────────────────────────────────────────────────────
THIS_FILE = os.path.abspath(__file__)
ROOT      = os.path.dirname(os.path.dirname(THIS_FILE))
sys.path.insert(0, ROOT)

# ── Debug: confirm which Python is running ─────────────────────────────────────
print(f"[security-agent] Python : {sys.executable}", file=sys.stderr, flush=True)

# ── pygls 1.3.1 imports ────────────────────────────────────────────────────────
from pygls.server import LanguageServer
from lsprotocol.types import (
    TEXT_DOCUMENT_DID_SAVE,
    TEXT_DOCUMENT_DID_OPEN,
    TEXT_DOCUMENT_DID_CLOSE,
    TEXT_DOCUMENT_DID_CHANGE,
    TEXT_DOCUMENT_CODE_ACTION,
    DidSaveTextDocumentParams,
    DidOpenTextDocumentParams,
    DidCloseTextDocumentParams,
    DidChangeTextDocumentParams,
    CodeAction,
    CodeActionKind,
    CodeActionOptions,          # ← needed to advertise lightbulb capability
    CodeActionParams,
    Command,
    Diagnostic,
    DiagnosticSeverity,
    Range,
    Position,
    WorkspaceEdit,
    TextEdit,
    MessageType,
    OptionalVersionedTextDocumentIdentifier,
    TextDocumentEdit,
)

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    stream = sys.stderr,
    level  = logging.INFO,
    format = "[security-agent] %(levelname)s: %(message)s"
)
log = logging.getLogger(__name__)

# ── Config ─────────────────────────────────────────────────────────────────────
BACKEND_URL      = "http://localhost:8765"
SCAN_ENDPOINT    = f"{BACKEND_URL}/scan"
SUGGEST_ENDPOINT = f"{BACKEND_URL}/suggest"
HEALTH_CHECK     = f"{BACKEND_URL}/health"
REQUEST_TIMEOUT  = 10
SUGGEST_TIMEOUT  = 900

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx",
    ".java", ".go", ".rb", ".php",
    ".env", ".yaml", ".yml", ".toml",
    ".json", ".ini", ".cfg", ".conf"
}

# ── Initialize server ──────────────────────────────────────────────────────────
# Bug Fix 2: Pass CodeActionOptions so VS Code knows lightbulb is supported
server = LanguageServer("security-agent", "0.1")

# ── In-memory issue store ──────────────────────────────────────────────────────
_file_issues: dict[str, list[dict]] = {}

# ── Helpers ────────────────────────────────────────────────────────────────────

def get_filename_from_uri(uri: str) -> str:
    path = uri.replace("file:///", "").replace("file://", "")
    return os.path.basename(path)

def get_full_path_from_uri(uri: str) -> str:
    path = uri.replace("file:///", "").replace("file://", "")
    if len(path) > 1 and path[1] == ":":
        return path
    return "/" + path

def is_supported_file(uri: str) -> bool:
    filename = get_filename_from_uri(uri)
    _, ext   = os.path.splitext(filename.lower())
    if not ext and filename.startswith("."):
        return True
    return ext in SUPPORTED_EXTENSIONS

def is_backend_running() -> bool:
    try:
        return requests.get(HEALTH_CHECK, timeout=2).status_code == 200
    except Exception:
        return False

def severity_to_lsp(severity: str) -> DiagnosticSeverity:
    return {
        "critical": DiagnosticSeverity.Error,
        "high":     DiagnosticSeverity.Error,
        "medium":   DiagnosticSeverity.Warning,
        "low":      DiagnosticSeverity.Information,
    }.get(severity.lower(), DiagnosticSeverity.Warning)

def build_diagnostic_message(issue: dict) -> str:
    sev     = issue.get("severity", "high").upper()
    var     = issue.get("variable_name", "")
    val     = issue.get("value_preview", "***")
    fix     = issue.get("suggestion", "Move to environment variable")
    icon    = {"CRITICAL": "🚨", "HIGH": "⚠️", "MEDIUM": "⚡", "LOW": "💡"}.get(sev, "⚠️")
    reasons = issue.get("reasons", [])
    reason_text = "\n".join(f"  • {r}" for r in reasons[:2])

    parts = [f"{icon} [SECURITY] {sev} — {issue.get('issue_type', 'secret')}"]
    if var and var != "unknown":
        parts.append(f"Variable : {var} = {val}")
    if reason_text:
        parts.append(f"Findings :\n{reason_text}")
    parts.append(f"Basic Fix: {fix}")
    parts.append("💡 Click the lightbulb for Expert AI analysis")
    return "\n".join(parts)

# ── Core scan function ─────────────────────────────────────────────────────────

def scan_code(code: str, filename: str, uri: str) -> list[Diagnostic]:
    diagnostics = []
    try:
        log.info(f"Scanning: {filename}")
        r = requests.post(
            SCAN_ENDPOINT,
            json={"code": code, "filename": filename},
            timeout=REQUEST_TIMEOUT
        )
        if r.status_code != 200:
            log.warning(f"Backend returned {r.status_code}")
            return []

        data   = r.json()
        issues = data.get("issues", [])
        _file_issues[uri] = issues
        log.info(f"{len(issues)} issues | verdict: {data.get('verdict')}")

        for issue in issues:
            line_0 = max(0, issue.get("line_number", 1) - 1)
            diagnostics.append(Diagnostic(
                range    = Range(
                    start = Position(line=line_0, character=0),
                    end   = Position(line=line_0, character=200)
                ),
                message  = build_diagnostic_message(issue),
                severity = severity_to_lsp(issue.get("severity", "high")),
                source   = "Security Agent",
                code     = issue.get("issue_type", "secret"),
            ))

    except requests.exceptions.ConnectionError:
        log.warning("Backend not running at localhost:8765")
        diagnostics.append(Diagnostic(
            range    = Range(
                start=Position(line=0, character=0),
                end  =Position(line=0, character=1)
            ),
            message  = "⚠️ Security Agent backend not running.\nRun: uvicorn backend.main:app --port 8765",
            severity = DiagnosticSeverity.Information,
            source   = "Security Agent",
        ))
    except requests.exceptions.Timeout:
        log.warning(f"Scan timed out after {REQUEST_TIMEOUT}s")
    except Exception as e:
        log.error(f"Scan error: {e}")

    return diagnostics

# ── Code Actions — lightbulb ───────────────────────────────────────────────────
# Bug Fix 2: options=CodeActionOptions(...) tells VS Code this server has a
# lightbulb. Without this VS Code never asks the server for code actions.

@server.feature(
    TEXT_DOCUMENT_CODE_ACTION,
    CodeActionOptions(
        code_action_kinds=[
            CodeActionKind.QuickFix,
            CodeActionKind.RefactorRewrite,
        ],
        resolve_provider=False,
    )
)
def code_actions(ls: LanguageServer, params: CodeActionParams):
    uri   = params.text_document.uri
    items = []

    # Option 1: Full file expert review — always offered
    items.append(CodeAction(
        title = "🕵️  Security Expert: Full File Review (RAG Analysis)",
        kind  = CodeActionKind.RefactorRewrite,
        command = Command(
            title     = "Expert Review",
            command   = "security.expert_review",
            arguments = [uri]
        )
    ))

    # Option 2: Per-diagnostic fix and explain
    for diagnostic in params.context.diagnostics:
        if diagnostic.source != "Security Agent":
            continue

        issue_type = diagnostic.code if isinstance(diagnostic.code, str) else "secret"
        line_num   = diagnostic.range.start.line

        fix_action = CodeAction(
            title = f"✨  Expert Fix: {issue_type} (RAG + Impact Analysis)",
            kind  = CodeActionKind.QuickFix,
            command = Command(
                title     = "Expert Fix",
                command   = "security.expert_fix",
                arguments = [uri, issue_type, line_num]
            )
        )
        # isPreferred makes the lightbulb appear automatically on the line
        fix_action.is_preferred = True
        items.append(fix_action)

        items.append(CodeAction(
            title = "📖  Explain: Why is this dangerous?",
            kind  = CodeActionKind.QuickFix,
            command = Command(
                title     = "Explain Issue",
                command   = "security.explain_issue",
                arguments = [uri, issue_type, line_num]
            )
        ))

    return items

# ── Command: Full file expert review ──────────────────────────────────────────

@server.command("security.expert_review")
def expert_review_handler(ls: LanguageServer, args: list):
    if not args:
        return

    uri      = args[0]
    filename = get_filename_from_uri(uri)

    ls.show_message(
        "🔍 Security Agent: Analysing with RAG + phi3:mini...",
        msg_type=MessageType.Info
    )

    try:
        doc  = ls.workspace.get_text_document(uri)
        code = doc.source
    except Exception as e:
        ls.show_message(f"Cannot read file: {e}", msg_type=MessageType.Error)
        return

    try:
        r = requests.post(
            SUGGEST_ENDPOINT,
            json={
                "code":     code,
                "filename": filename,
                "issue":    {"issue_type": "architectural_review", "severity": "high"},
                "mode":     "senior"
            },
            timeout=SUGGEST_TIMEOUT
        )

        if r.status_code == 200:
            data        = r.json()
            explanation = data.get("explanation", "No explanation returned")
            fix         = data.get("fix",         "No fix returned")
            standard    = data.get("standard",    "OWASP")
            confidence  = data.get("confidence",  0)
            domain      = data.get("domain",      "general")
            steps       = data.get("steps",       [])
            model       = data.get("model_used",  "unknown")
            steps_text  = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(steps))

            report = (
                f"\n🛡️  SECURITY EXPERT REPORT — {filename}\n"
                f"{'━'*50}\n"
                f"Model     : {model}\n"
                f"Domain    : {domain}\n"
                f"Standard  : {standard}\n"
                f"Confidence: {confidence}%\n\n"
                f"💡 EXPLANATION:\n{explanation}\n\n"
                f"✅ RECOMMENDED FIX:\n{fix}\n\n"
                f"📋 STEPS:\n{steps_text if steps_text else '  See explanation above'}\n"
                f"{'━'*50}"
            )

            print(report, file=sys.stderr, flush=True)
            ls.show_message(
                "Expert review complete — check Security Agent output panel",
                msg_type=MessageType.Info
            )
        else:
            ls.show_message(f"Backend returned {r.status_code}", msg_type=MessageType.Warning)

    except requests.exceptions.Timeout:
        ls.show_message(
            "Expert review timed out — model may be loading, try again in 30s",
            msg_type=MessageType.Warning
        )
    except Exception as e:
        log.error(f"Expert review error: {e}")
        ls.show_message(f"Expert review failed: {str(e)}", msg_type=MessageType.Error)

# ── Command: Expert fix ────────────────────────────────────────────────────────

@server.command("security.expert_fix")
def expert_fix_handler(ls: LanguageServer, args: list):
    if len(args) < 3:
        return

    uri        = args[0]
    issue_type = args[1]
    line_num   = int(args[2])
    filename   = get_filename_from_uri(uri)

    ls.show_message(
        f"🔧 Getting expert fix for {issue_type}...",
        msg_type=MessageType.Info
    )

    try:
        doc  = ls.workspace.get_text_document(uri)
        code = doc.source

        r = requests.post(
            SUGGEST_ENDPOINT,
            json={
                "code":     code,
                "filename": filename,
                "issue":    {"issue_type": issue_type, "severity": "high"},
                "mode":     "senior"
            },
            timeout=SUGGEST_TIMEOUT
        )

        if r.status_code != 200:
            ls.show_message(f"Backend returned {r.status_code}", msg_type=MessageType.Warning)
            return

        data = r.json()
        fix  = data.get("fix", "")

        if not fix or fix in ("No fix returned", "See explanation above"):
            print(f"\n[Expert Fix — No auto-fix]\n{data.get('explanation','')}", file=sys.stderr, flush=True)
            ls.show_message(
                "No automatic fix available — see Security Agent output panel",
                msg_type=MessageType.Info
            )
            return

        # ── Bug Fix 1: ls.apply_edit() NOT ls.workspace.apply_edit() ──────────
        fix_range      = Range(
            start=Position(line=line_num, character=0),
            end  =Position(line=line_num, character=9999)
        )
        text_doc_edit  = TextDocumentEdit(
            text_document = OptionalVersionedTextDocumentIdentifier(
                uri     = uri,
                version = doc.version
            ),
            edits = [TextEdit(range=fix_range, new_text=fix)]
        )
        workspace_edit = WorkspaceEdit(document_changes=[text_doc_edit])

        # ✅ Correct API: ls.apply_edit() — confirmed by pygls 1.3.1 source
        ls.apply_edit(workspace_edit)

        print(
            f"\n[Expert Fix Applied]\n"
            f"Issue      : {issue_type}\n"
            f"Fix        : {fix}\n"
            f"Explanation: {data.get('explanation', '')}\n",
            file=sys.stderr, flush=True
        )
        ls.show_message(
            f"✅ Expert fix applied! Standard: {data.get('standard', 'OWASP')}",
            msg_type=MessageType.Info
        )

    except requests.exceptions.Timeout:
        ls.show_message("Fix timed out — try again", msg_type=MessageType.Warning)
    except Exception as e:
        log.error(f"Expert fix error: {e}")
        ls.show_message(f"Fix failed: {str(e)}", msg_type=MessageType.Error)

# ── Command: Explain issue ─────────────────────────────────────────────────────

@server.command("security.explain_issue")
def explain_issue_handler(ls: LanguageServer, args: list):
    if len(args) < 3:
        return

    uri        = args[0]
    issue_type = args[1]
    line_num   = int(args[2])
    filename   = get_filename_from_uri(uri)

    ls.show_message(
        f"📖 Getting explanation for {issue_type}...",
        msg_type=MessageType.Info
    )

    try:
        doc        = ls.workspace.get_text_document(uri)
        lines      = doc.source.splitlines()
        line_text  = lines[line_num] if line_num < len(lines) else ""

        r = requests.post(
            SUGGEST_ENDPOINT,
            json={
                "code":     line_text,
                "filename": filename,
                "issue":    {"issue_type": issue_type, "severity": "high"},
                "mode":     "junior"
            },
            timeout=SUGGEST_TIMEOUT
        )

        if r.status_code != 200:
            ls.show_message(f"Explanation failed: {r.status_code}", msg_type=MessageType.Warning)
            return

        data        = r.json()
        explanation = data.get("explanation", "No explanation returned")
        fix         = data.get("fix",         "No fix returned")
        standard    = data.get("standard",    "OWASP")
        steps       = data.get("steps",       [])
        confidence  = data.get("confidence",  0)
        domain      = data.get("domain",      "general")
        steps_text  = "\n".join(f"  {i+1}. {s}" for i, s in enumerate(steps))

        output = (
            f"\n📖 SECURITY EXPLANATION — Line {line_num + 1} of {filename}\n"
            f"{'━'*55}\n"
            f"Issue     : {issue_type}\n"
            f"Domain    : {domain}\n"
            f"Standard  : {standard}\n"
            f"Confidence: {confidence}%\n\n"
            f"WHY THIS IS DANGEROUS:\n{explanation}\n\n"
            f"HOW TO FIX IT:\n{fix}\n\n"
            f"IMMEDIATE STEPS:\n{steps_text if steps_text else '  See fix above'}\n"
            f"{'━'*55}\n"
        )

        print(output, file=sys.stderr, flush=True)
        
        # Show the actual explanation in the VS Code small box popup
        popup_msg = f"📖 {issue_type.upper()}\n\nWHY: {explanation}\n\nFIX: {fix}"
        ls.show_message(
            popup_msg,
            msg_type=MessageType.Info
        )

    except requests.exceptions.Timeout:
        ls.show_message("Explanation timed out — try again", msg_type=MessageType.Warning)
    except Exception as e:
        log.error(f"Explain error: {e}")
        ls.show_message(f"Explain failed: {str(e)}", msg_type=MessageType.Error)

# ── Standard LSP event handlers ────────────────────────────────────────────────

@server.feature(TEXT_DOCUMENT_DID_OPEN)
def did_open(ls: LanguageServer, params: DidOpenTextDocumentParams):
    uri      = params.text_document.uri
    filename = get_filename_from_uri(uri)
    if not is_supported_file(uri):
        return
    log.info(f"Opened: {filename}")
    ls.publish_diagnostics(uri, scan_code(params.text_document.text, filename, uri))

@server.feature(TEXT_DOCUMENT_DID_SAVE)
def did_save(ls: LanguageServer, params: DidSaveTextDocumentParams):
    uri      = params.text_document.uri
    filename = get_filename_from_uri(uri)
    if not is_supported_file(uri):
        log.info(f"Skipped: {filename}")
        return

    log.info(f"Saved: {filename}")

    try:
        doc  = ls.workspace.get_text_document(uri)
        code = doc.source
    except Exception:
        try:
            with open(get_full_path_from_uri(uri), "r", encoding="utf-8", errors="ignore") as f:
                code = f.read()
        except Exception as e:
            log.error(f"Cannot read {filename}: {e}")
            return

    print(f"\n{'='*50}", file=sys.stderr)
    print(f"[security-agent] Saved  : {filename}", file=sys.stderr)
    print(f"[security-agent] Size   : {len(code)} chars", file=sys.stderr)
    print(f"{'='*50}", file=sys.stderr, flush=True)

    diagnostics = scan_code(code, filename, uri)
    ls.publish_diagnostics(uri, diagnostics)
    log.info(f"Published {len(diagnostics)} diagnostic(s) for {filename}")

@server.feature(TEXT_DOCUMENT_DID_CHANGE)
def did_change(ls: LanguageServer, params: DidChangeTextDocumentParams):
    pass

@server.feature(TEXT_DOCUMENT_DID_CLOSE)
def did_close(ls: LanguageServer, params: DidCloseTextDocumentParams):
    uri = params.text_document.uri
    _file_issues.pop(uri, None)
    ls.publish_diagnostics(uri, [])
    log.info(f"Cleared: {get_filename_from_uri(uri)}")

# ── Entry point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("[security-agent] LSP Server starting (pygls 1.3.1 — Expert Mode)...", file=sys.stderr)

    if is_backend_running():
        print(f"[security-agent] ✅ Backend running at {BACKEND_URL}", file=sys.stderr)
    else:
        print(f"[security-agent] ⚠️  Backend NOT running at {BACKEND_URL}", file=sys.stderr)
        print(f"[security-agent]    Run: uvicorn backend.main:app --port 8765", file=sys.stderr)

    print("[security-agent] Ready — waiting for IDE events...", file=sys.stderr, flush=True)
    server.start_io()