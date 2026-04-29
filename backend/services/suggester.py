"""
suggester.py — ARCHITECTURAL EXPERT VERSION
Optimized for dual-model routing (Gemma 2 + Phi-3) and RAG integration.
"""

import httpx
import asyncio
import re
import time
import logging
from dataclasses import dataclass
from typing import Optional, List

# ── Local Imports ─────────────────────────────────────────────────────────────
# Ensure these files exist in your project structure
try:
    from rag.retriever import retrieve
except ImportError:
    # Mock retrieve if not found for standalone testing
    def retrieve(query, domain=None, top_k=3): return []

# ── Config ────────────────────────────────────────────────────────────────────
OLLAMA_BASE     = "http://localhost:11434"
FAST_MODEL      = "gemma2:2b"  # For triage/objectives
CODE_MODEL      = "phi3:mini"   # For expert reasoning

FAST_TIMEOUT    = 120 # Increased to 120s for extremely slow initial model load times
CODE_TIMEOUT    = 900 # Increased to 15 minutes for extremely slow CPU inference
CONNECT_TIMEOUT = 5

log = logging.getLogger(__name__)

# ── Dataclass ─────────────────────────────────────────────────────────────────
@dataclass
class Suggestion:
    explanation: str
    fix: str
    impact: str         # Added for Expert Workflow
    objective: str      # Added for Expert Workflow
    standard: str
    confidence: int
    steps: list
    mode: str
    model_used: str
    domain: str

# ── Health Check ──────────────────────────────────────────────────────────────
_last_check = 0
_cached_status = True

async def is_ollama_running():
    global _last_check, _cached_status
    if time.time() - _last_check < 5:
        return _cached_status
    try:
        async with httpx.AsyncClient() as client:
            r = await client.get(f"{OLLAMA_BASE}/api/tags", timeout=CONNECT_TIMEOUT)
            _cached_status = r.status_code == 200
    except Exception:
        _cached_status = False
    _last_check = time.time()
    return _cached_status

# ── Ollama API Call ───────────────────────────────────────────────────────────
async def call_ollama(prompt: str, model: str, timeout: int, max_tokens=600):
    try:
        async with httpx.AsyncClient() as client:
            r = await client.post(
                f"{OLLAMA_BASE}/api/generate",
                json={
                    "model": model,
                    "prompt": prompt,
                    "stream": False,
                    "keep_alive": "5m",  # Prevents instant unload, saving disk IO and RAM spikes
                    "options": {"temperature": 0.1, "num_predict": max_tokens}
                },
                timeout=timeout
            )
            r.raise_for_status()
            return r.json().get("response", "").strip()
    except Exception as e:
        print(f"[suggester] LLM Error ({model}): {repr(e)}")
        return None

# ── Objective Detection (Bypassed to save RAM) ───────────────────────────────
async def get_file_objective(code: str):
    """Bypassed Gemma 2 call to save memory. Returns default objective."""
    return "General logic implementation"

# ── Domain Detection ──────────────────────────────────────────────────────────
async def detect_domain(code: str, filename: str):
    rules = {
        "banking": ["payment", "transaction", "bank", "stripe", "pci", "creditcard"],
        "healthcare": ["patient", "medical", "hipaa", "health", "clinical"],
        "ecommerce": ["cart", "order", "checkout", "sku", "product"],
        "gaming": ["player", "score", "game", "unity", "unreal"],
        "web": ["django", "flask", "fastapi", "html", "css", "react"]
    }
    code_low = code.lower()
    fname_low = filename.lower()
    for d, keys in rules.items():
        if any(k in code_low or k in fname_low for k in keys):
            return d
    return "general"

# ── Expert Parser ─────────────────────────────────────────────────────────────
def parse_expert_response(text: str):
    """Parses Phi-3's structured impact analysis."""
    sections = {
        "PROPOSED_FIX": "",
        "WHY_BETTER": "",
        "IMPACT_ANALYSIS": "",
        "STANDARD": "OWASP",
        "CONFIDENCE": "80",
        "STEPS": ""
    }
    current = None
    buf = []

    for line in text.splitlines():
        line = line.strip()
        matched = None
        for k in sections:
            if line.upper().startswith(f"{k}:"):
                matched = k
                break

        if matched:
            if current: sections[current] = "\n".join(buf).strip()
            current = matched
            buf = [line[len(matched)+1:].strip()]
        elif current:
            buf.append(line)

    if current: sections[current] = "\n".join(buf).strip()

    # Post-process steps
    steps = [re.sub(r"^\d+[\).\s]+", "", s).strip() for s in sections["STEPS"].splitlines() if s.strip()]
    
    confidence_matches = re.findall(r"\d+", sections["CONFIDENCE"] or "80")
    confidence_val = int(confidence_matches[0]) if confidence_matches else 80

    return {
        "fix": re.sub(r"```.*?```", "", sections["PROPOSED_FIX"], flags=re.DOTALL).strip(),
        "explanation": sections["WHY_BETTER"],
        "impact": sections["IMPACT_ANALYSIS"],
        "standard": sections["STANDARD"].split("\n")[0],
        "confidence": confidence_val,
        "steps": steps or ["Follow security best practices"]
    }

# ── Main Generator ────────────────────────────────────────────────────────────
async def generate_suggestion(code: str, issue: dict, filename="code.py", mode="senior"):
    """
    Main Entry Point.
    If 'mode' is 'expert_review', it performs an architectural analysis.
    """
    issue_type = issue.get("issue_type", "security_vulnerability")
    severity   = issue.get("severity", "high")

    # 1. Fallback if Ollama is down
    if not await is_ollama_running():
        return Suggestion(
            explanation="Ollama offline. Use environment variables for secrets.",
            fix="import os\nval = os.getenv('KEY')",
            impact="Reduces exposure risk.", objective="Code Review",
            standard="CWE-798", confidence=50, steps=["Check env vars"],
            mode="static_fallback", model_used="none", domain="general"
        )

    # Fast path for 'Explain' feature to avoid full architectural review
    if mode == "junior":
        prompt = f"""
You are a security assistant. Briefly explain why this line of code is dangerous ({issue_type}). Keep it to 1-2 sentences.
CODE:
{code}

Respond in this EXACT format:

WHY_BETTER:
(Your brief explanation)

PROPOSED_FIX:
(A 1-line secure fix)
"""
        res = await call_ollama(prompt, CODE_MODEL, FAST_TIMEOUT, max_tokens=150)
        if res:
            parsed = parse_expert_response(res)
            # parse_expert_response maps WHY_BETTER -> explanation, PROPOSED_FIX -> fix
            return Suggestion(
                explanation=parsed.get("explanation", "") or "Please review the security of this line.",
                fix=parsed.get("fix", "") or "No specific fix provided.",
                impact="N/A", objective="Line explanation", standard="OWASP",
                confidence=90, steps=[], mode="junior", model_used=CODE_MODEL, domain="general"
            )
        else:
            return Suggestion(
                explanation="Could not generate explanation (model timeout).",
                fix="", impact="", objective="", standard="", confidence=0, steps=[],
                mode="junior", model_used="none", domain="general"
            )

    # 2. Objective & Domain Detection (Gemma 2)
    objective_task = get_file_objective(code)
    domain_task = detect_domain(code, filename)
    objective, domain = await asyncio.gather(objective_task, domain_task)

    # 3. RAG Retrieval (LanceDB)
    # Search for specific rules based on the issue and objective
    rag_query = f"{issue_type} security best practices in {domain} domain"
    context = retrieve(rag_query, domain=domain, top_k=3)
    context_text = "\n".join([f"- {c['content']}" for c in context])

    # 4. Expert Prompt Construction
    prompt = f"""
You are a Principal Security Architect.
FILE OBJECTIVE: {objective}
DOMAIN: {domain}

CODE:
{code[:800]}

ISSUE: {issue_type}
SEVERITY: {severity}
SECURITY CONTEXT:
{context_text}

Respond in this EXACT format:

PROPOSED_FIX:
(The secure code implementation)

WHY_BETTER:
(Technical rationale for this approach)

IMPACT_ANALYSIS:
(Compare current approach vs proposed. Detail the security gain.)

STANDARD:
(Relevant compliance standard like PCI-DSS, HIPAA, or OWASP)

CONFIDENCE:
(Numeric 0-100)

STEPS:
(Numbered list of implementation steps)
"""

    # 5. Call Expert Model (Phi-3 Mini)
    res = await call_ollama(prompt, CODE_MODEL, CODE_TIMEOUT, 800)

    # 6. (Removed Fallback to Fast Model to save memory)
    if not res:
        print("[suggester] Expert model failed, no fallback to prevent OOM")

    # 7. Final Response Parsing
    if res:
        parsed = parse_expert_response(res)
        return Suggestion(
            **parsed,
            objective=objective,
            mode="expert_review" if severity == "critical" else "standard",
            model_used=CODE_MODEL,
            domain=domain
        )

    # 8. Ultimate Fallback
    return Suggestion(
        explanation="Could not generate expert suggestion. Reverting to basic safety.",
        fix="Check security documentation.",
        impact="Unknown", objective=objective, standard="OWASP",
        confidence=30, steps=["Review manually"],
        mode="emergency_fallback", model_used="none", domain=domain
    )

# ── Test Suite ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    async def test():
        test_code = "jwt_secret = 'my-company-signing-key-2024'"
        test_issue = {"issue_type": "hardcoded_jwt_secret", "severity": "critical"}
        
        print("\n[TEST] Generating Expert Review...")
        start = time.time()
        res = await generate_suggestion(test_code, test_issue, "auth_service.py")
        
        print(f"\n=== ARCHITECTURAL EXPERT RESULT ({round(time.time()-start, 2)}s) ===")
        print(f"OBJECTIVE: {res.objective}")
        print(f"DOMAIN:    {res.domain}")
        print(f"IMPACT:    {res.impact}")
        print(f"EXPERT FIX:\n{res.fix}")
        print(f"STEPS:     {res.steps}")

    asyncio.run(test())