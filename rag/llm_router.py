import os
import requests
import litellm
from litellm import completion

# ── Configuration ──────────────────────────────────────────
# Ensure LiteLLM points to your local Ollama instance
os.environ["OLLAMA_API_BASE"] = "http://localhost:11434"

MODELS = {
    # Lightweight (1.6GB) — Triage, Domain Detection, Summary
    "fast": "ollama/gemma2:2b",
    
    # Heavy (4GB) — Expert Reasoning, Impact Analysis, RAG Fixes
    "code": "ollama/phi3:mini",
    
    # Embeddings (270MB)
    "embed": "ollama/nomic-embed-text",
}

# ── Utility: Embeddings ────────────────────────────────────
def get_embedding(text: str) -> list[float]:
    """Generates a 768-dim vector using nomic-embed-text."""
    response = requests.post(
        "http://localhost:11434/api/embeddings",
        json={"model": "nomic-embed-text", "prompt": text}
    )
    return response.json()["embedding"]

# ── Gemma 2:2b (The Sentry / Fast Triage) ──────────────────
def detect_domain(code: str, filename: str) -> str:
    """Classifies the industry domain to narrow RAG search."""
    prompt = f"""Classify this code into ONE domain:
banking, healthcare, gaming, ecommerce, web, general
Filename: {filename}
Code: {code[:400]}
Reply with ONLY the domain name."""

    response = completion(
        model=MODELS["fast"],
        messages=[{"role": "user", "content": prompt}],
        max_tokens=10,
        temperature=0
    )
    domain = response.choices[0].message.content.strip().lower()
    valid = ["banking","healthcare","gaming","ecommerce","web","general"]
    return domain if domain in valid else "general"

def get_file_objective(code: str) -> str:
    """Summarizes the entire file intent for high-level context."""
    prompt = f"Summarize the technical objective of this file in one concise sentence: {code[:1200]}"
    response = completion(
        model=MODELS["fast"],
        messages=[{"role": "user", "content": prompt}],
        temperature=0.1
    )
    return response.choices[0].message.content.strip()

def quick_classify(code: str, issue_type: str) -> str:
    """Fast check — is this a real issue or false positive?"""
    prompt = f"You are a security scanner. Code: {code[:300]} Issue: {issue_type}. Is this a real security risk? YES or NO and 1 sentence reason."
    response = completion(
        model=MODELS["fast"],
        messages=[{"role": "user", "content": prompt}],
        max_tokens=80,
        temperature=0.1
    )
    return response.choices[0].message.content.strip()

# ── Phi-3 Mini (The Expert / Impact Analysis) ──────────────
def generate_advanced_suggestion(code: str, issue: dict, rag_context: list[dict]) -> dict:
    """
    Expert-level architectural review.
    Compares current approach vs suggested approach with Impact Analysis.
    """
    context_text = ""
    if rag_context:
        context_text = "\n\nRelevant Security Standards:\n"
        for r in rag_context[:3]:
            context_text += f"- [{r['standard']}] {r['content'][:300]}\n"

    prompt = f"""You are a Principal Security Architect.
Vulnerable code:
{code[:1000]}

Detected issue: {issue.get('type', 'unknown')} 
{context_text}

Provide an expert-level better approach. Respond in this EXACT format:

PROPOSED_FIX:
(The secure code implementation)

WHY_THIS_APPROACH:
(Technical rationale based on architecture)

IMPACT_ANALYSIS:
(Compare the old 'wrong' approach vs this new approach. Detail the specific security gain.)

CONFIDENCE:
(0-100)"""

    response = completion(
        model=MODELS["code"],
        messages=[{"role": "user", "content": prompt}],
        max_tokens=1000,
        temperature=0.1
    )

    raw = response.choices[0].message.content.strip()
    return parse_expert_response(raw, issue)

# ── Response Parser ────────────────────────────────────────
def parse_expert_response(raw: str, issue: dict) -> dict:
    """Parses the structured output from Phi-3 Mini."""
    result = {
        "explanation": "", # Maps to WHY_THIS_APPROACH
        "fix":         "", # Maps to PROPOSED_FIX
        "impact":      "", # Maps to IMPACT_ANALYSIS
        "standard":    issue.get("standard", "OWASP"),
        "confidence":  70,
        "model_used":  "Phi-3 Mini (Expert)"
    }
    
    sections = {
        "PROPOSED_FIX:": "fix",
        "WHY_THIS_APPROACH:": "explanation",
        "IMPACT_ANALYSIS:": "impact",
        "CONFIDENCE:": "confidence"
    }
    
    current_key = None
    buffer = []
    lines = raw.split("\n")

    for line in lines:
        found_header = False
        for header, key in sections.items():
            if line.startswith(header):
                if current_key:
                    result[current_key] = "\n".join(buffer).strip()
                current_key = key
                buffer = [line.replace(header, "").strip()]
                found_header = True
                break
        
        if not found_header and current_key:
            buffer.append(line)

    # Final buffer flush
    if current_key:
        if current_key == "confidence":
            try:
                result["confidence"] = int(''.join(filter(str.isdigit, "".join(buffer))))
            except:
                result["confidence"] = 70
        else:
            result[current_key] = "\n".join(buffer).strip()

    return result

# ── Safe Wrapper (Fallback) ────────────────────────────────
def generate_suggestion_safe(code, issue, rag_context):
    """Attempt Expert Review, fallback to Fast Triage if model fails."""
    try:
        return generate_advanced_suggestion(code, issue, rag_context)
    except Exception as e:
        print(f"Phi-3 failed ({e}), falling back to Gemma 2")
        prompt = f"Briefly explain the security risk of {issue.get('type')} and show a one-line fix: {code[:200]}"
        response = completion(
            model=MODELS["fast"],
            messages=[{"role": "user", "content": prompt}],
            max_tokens=250
        )
        return {
            "explanation": response.choices[0].message.content,
            "fix": "Refer to explanation",
            "impact": "Minimal (Fallback Analysis)",
            "standard": "OWASP",
            "confidence": 40,
            "model_used": "Gemma 2 (Fallback)"
        }