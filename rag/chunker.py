import os
import re
from pathlib import Path

# ─────────────────────────────────────────────────────────────
# DOMAIN / METADATA DETECTION
# ─────────────────────────────────────────────────────────────
def detect_domain_from_path(filepath: str) -> str:
    path = filepath.lower()
    if "banking" in path:    return "banking"
    if "healthcare" in path: return "healthcare"
    if "gaming" in path:     return "gaming"
    if "ecommerce" in path:  return "ecommerce"
    if "web" in path:        return "web"
    return "universal"


def detect_severity(text: str) -> str:
    text_lower = text.lower()
    if "critical" in text_lower: return "critical"
    if "high" in text_lower:     return "high"
    if "medium" in text_lower:   return "medium"
    return "low"


def detect_standard(text: str) -> str:
    if "pci" in text.lower(): return "PCI-DSS"
    if "hipaa" in text.lower(): return "HIPAA"
    if "owasp" in text.lower(): return "OWASP"
    if "nist" in text.lower(): return "NIST"
    if "cwe" in text.lower(): return "CWE"
    return "general"


# ─────────────────────────────────────────────────────────────
# CHUNKING LOGIC
# ─────────────────────────────────────────────────────────────
def chunk_markdown_file(filepath: str) -> list[dict]:
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()

    sections = re.split(r'\n(?=## )', content)
    chunks = []

    for section in sections:
        section = section.strip()

        # Skip tiny/noisy text
        if len(section.split()) < 30:
            continue

        if len(section) > 2000:
            paragraphs = section.split("\n\n")
            for para in paragraphs:
                para = para.strip()
                if len(para.split()) < 30:
                    continue

                chunks.append({
                    "content":  para,
                    "domain":   detect_domain_from_path(filepath),
                    "severity": detect_severity(para),
                    "standard": detect_standard(para),
                    "source":   Path(filepath).name,
                    "filepath": filepath
                })
        else:
            chunks.append({
                "content":  section,
                "domain":   detect_domain_from_path(filepath),
                "severity": detect_severity(section),
                "standard": detect_standard(section),
                "source":   Path(filepath).name,
                "filepath": filepath
            })

    return chunks


# ─────────────────────────────────────────────────────────────
# FILE FILTERING
# ─────────────────────────────────────────────────────────────
def is_valid_file(filepath: str) -> bool:
    name = os.path.basename(filepath).lower()

    skip_keywords = [
        "license", "contributing", "code_of_conduct",
        "guideline", "helpguide", "index", "template",
        "proposal", "readme", "preface", ".github"
    ]

    if any(k in name for k in skip_keywords):
        return False

    return True


# ─────────────────────────────────────────────────────────────
# PROTOTYPE FILE SELECTION
# ─────────────────────────────────────────────────────────────
IMPORTANT_OWASP_TOPICS = [
    "injection", "xss", "csrf", "authentication", "authorization",
    "session", "jwt", "secrets", "cryptographic", "password",
    "input_validation", "access_control", "sql", "xxe", "ssrf",
    "deserialization", "file_upload", "api", "rest", "graphql",
    "oauth", "logging", "error", "headers", "csp", "clickjacking",
    "cors", "dependency", "docker", "kubernetes"
]


def select_prototype_files(md_files):
    owasp_candidates = []
    domain_files = {}

    for f in md_files:
        path = str(f).lower()
        name = f.name.lower()

        # ── DOMAIN: pick 1 per domain ──
        for domain in ["banking", "healthcare", "gaming", "ecommerce", "web"]:
            if domain in path and domain not in domain_files:
                domain_files[domain] = f

        # ── OWASP cheat sheets ──
        if "cheat_sheet" in name:
            score = sum(1 for t in IMPORTANT_OWASP_TOPICS if t in name)
            if score > 0:
                owasp_candidates.append((score, f))

    # Sort by relevance score (descending)
    owasp_candidates.sort(key=lambda x: -x[0])

    # Pick top 50 OWASP files
    top_owasp = [f for _, f in owasp_candidates[:50]]

    selected = top_owasp + list(domain_files.values())

    return selected


# ─────────────────────────────────────────────────────────────
# MAIN LOADER
# ─────────────────────────────────────────────────────────────
def load_all_chunks(knowledge_dir: str = "knowledge") -> list[dict]:
    all_chunks = []
    knowledge_path = Path(knowledge_dir)

    md_files = list(knowledge_path.rglob("*.md"))
    print(f"Found {len(md_files)} markdown files")

    # Step 1: basic filtering
    filtered_files = [f for f in md_files if is_valid_file(str(f))]
    print(f"After filtering: {len(filtered_files)} files")

    # Step 2: prototype selection
    selected_files = select_prototype_files(filtered_files)

    print(f"\n🎯 Prototype Mode Enabled")
    print(f"OWASP files: {len(selected_files) - 5}")
    print(f"Domain files: 5")
    print(f"Total selected: {len(selected_files)}\n")

    print("📂 Selected files:")
    for f in selected_files:
        print(" -", f.name)

    # Step 3: chunking
    for filepath in selected_files:
        try:
            chunks = chunk_markdown_file(str(filepath))
            all_chunks.extend(chunks)
            print(f"  {filepath.name}: {len(chunks)} chunks")
        except Exception as e:
            print(f"  ERROR reading {filepath.name}: {e}")

    print(f"\nTotal chunks: {len(all_chunks)}")
    return all_chunks


# ─────────────────────────────────────────────────────────────
# DEBUG RUN
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    chunks = load_all_chunks()

    if chunks:
        print("\n--- Sample chunk ---")
        print(f"Domain   : {chunks[0]['domain']}")
        print(f"Standard : {chunks[0]['standard']}")
        print(f"Severity : {chunks[0]['severity']}")
        print(f"Preview  : {chunks[0]['content'][:200]}")