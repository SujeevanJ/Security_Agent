from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import time
import sys
import os

# ── Path setup MUST come before scanner imports ────────────────────────────────
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ── Local imports ──────────────────────────────────────────────────────────────
from backend.language_detector  import detect_language, get_capabilities
from backend.diff_parser         import parse_diff, group_chunks_by_file, reconstruct_code_from_chunks
from backend.services.suggester import generate_suggestion
from scanner.scorer              import scan

app = FastAPI(title="Security Agent", version="0.1")

# ── Data Models ───────────────────────────────────────────────────────────────
class SuggestRequest(BaseModel):
    code:     str
    filename: str = "code.py"
    issue:    dict = {}
    mode:     str  = "senior"   # "senior", "junior", or "expert_review"

# ── Basic Routes ───────────────────────────────────────────────────────────────
@app.get("/")
def home():
    return {"message": "Security Agent Backend is active"}

@app.get("/health")
def health():
    return {"status": "ok", "version": "0.1", "engine": "FastAPI + Ollama"}

# ── /scan: Real-time IDE Scanner ──────────────────────────────────────────────
@app.post("/scan")
async def code_scanner(request: Request):
    """
    Main endpoint for IDE save events.
    Triggers local scanners and returns diagnostics for red underlines.
    """
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    code     = data.get("code")
    filename = data.get("filename", "code.py")
    
    if not code:
        raise HTTPException(status_code=422, detail="Missing code content")

    language = data.get("language") or detect_language(filename)
    
    try:
        # Calls your local regex, AST, and entropy scanners
        result = scan(code, filename=filename)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scanner failure: {str(e)}")

    return JSONResponse(content={
        "blocked":           result.blocked,
        "verdict":           result.verdict,
        "summary":           result.summary,
        "total_score":       result.total_score,
        "scan_duration_ms": result.scan_duration_ms,
        "language":          result.language,
        "scanners_used":     get_capabilities(result.language)["description"],
        "issues": [
            {
                "line_number":   issue.line_number,
                "score":         issue.score,
                "verdict":       issue.verdict,
                "severity":      issue.severity,
                "variable_name": issue.variable_name,
                "value_preview": issue.value_preview,
                "reasons":       issue.reasons,
                "sources":       issue.sources,
                "suggestion":    issue.suggestion,
                "context":       issue.context,
                "issue_type":    issue.issue_type,
            }
            for issue in result.issues
        ]
    })

# ── /scan-commit: Git Pre-commit Firewall ────────────────────────────────────
@app.post("/scan-commit")
async def scan_commit(request: Request):
    """
    Handles the Git pre-commit hook logic.
    Only scans modified lines (+) to prevent blocking commits for existing code.
    """
    try:
        data = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON")

    diff = data.get("diff", "")
    if not diff:
        return JSONResponse(content={"blocked": False, "summary": "No changes to scan"})

    chunks  = parse_diff(diff)
    grouped = group_chunks_by_file(chunks)

    all_issues = []
    overall_blocked = False
    start = time.time()

    for filename, file_chunks in grouped.items():
        code_to_scan, line_map = reconstruct_code_from_chunks(file_chunks)
        if not code_to_scan.strip(): continue

        result = scan(code_to_scan, filename=filename)
        if result.blocked: overall_blocked = True

        for issue in result.issues:
            all_issues.append({
                "file":          filename,
                "line_number":   line_map.get(issue.line_number, issue.line_number),
                "severity":      issue.severity,
                "issue_type":    issue.issue_type,
                "variable_name": issue.variable_name,
                "reasons":       issue.reasons
            })

    return JSONResponse(content={
        "blocked":           overall_blocked,
        "verdict":           "block" if overall_blocked else "safe",
        "summary":           f"Scanned {len(grouped)} files in {round((time.time()-start)*1000)}ms",
        "issues":            all_issues
    })

# ── /suggest: The Expert Architect Review ────────────────────────────────────
@app.post("/suggest")
async def suggest_handler(req: SuggestRequest):
    """
    The High-Intelligence Endpoint.
    Uses Gemma 2 for objective detection and Phi-3 for Impact Analysis.
    """
    if req.code is None:
        raise HTTPException(status_code=422, detail="Code content required")

    try:
        # Trigger the Orchestrator (RAG + Dual Model Routing)
        result = await generate_suggestion(
            code     = req.code,
            issue    = req.issue,
            filename = req.filename,
            mode     = req.mode
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"LLM Reasoning Error: {str(e)}")

    # Return the full architectural report to the LSP
    return JSONResponse(content={
        "explanation": result.explanation,  # The 'Why' from Phi-3
        "fix":         result.fix,          # The 'Secure Code'
        "impact":      result.impact,       # The 'Old vs New' Comparison
        "objective":   result.objective,    # The 'Intent' detected by Gemma 2
        "standard":    result.standard,     # Compliance info (PCI-DSS, etc)
        "confidence":  result.confidence,
        "steps":       result.steps,        # Step-by-step implementation
        "mode":        result.mode,
        "model_used":  result.model_used,   # Shows 'Phi-3 Mini' in UI
        "domain":      result.domain        # Detected industry domain
    })