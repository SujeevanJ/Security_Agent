import os
import requests
import lancedb

OLLAMA_URL = "http://localhost:11434/api/embeddings"
EMBED_MODEL = "nomic-embed-text"
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "embeddings", "security_knowledge")

db    = lancedb.connect(DB_PATH)
try:
    table = db.open_table("security_rules")
except Exception:
    table = None

def get_embedding(text: str) -> list[float]:
    response = requests.post(OLLAMA_URL, json={
        "model": EMBED_MODEL,
        "prompt": text,
        "keep_alive": 0
    })
    return response.json()["embedding"]

def retrieve(query: str, domain: str = None, top_k: int = 5) -> list[dict]:
    if not table:
        return []
        
    query_vector = get_embedding(query)

    results = table.search(query_vector).limit(top_k * 3).to_list()

    # Filter by domain if provided
    if domain and domain != "universal":
        domain_results = [r for r in results if r["domain"] in (domain, "universal")]
        results = domain_results[:top_k] if domain_results else results[:top_k]
    else:
        results = results[:top_k]

    return [{
        "content":  r["content"],
        "domain":   r["domain"],
        "severity": r["severity"],
        "standard": r["standard"],
        "source":   r["source"],
        "score":    r.get("_distance", 0)
    } for r in results]


if __name__ == "__main__":
    # Test retrieval
    print("Testing retriever...\n")

    results = retrieve("hardcoded API key in Python code", domain="banking")
    for i, r in enumerate(results):
        print(f"Result {i+1}:")
        print(f"  Domain:   {r['domain']}")
        print(f"  Standard: {r['standard']}")
        print(f"  Severity: {r['severity']}")
        print(f"  Preview:  {r['content'][:150]}...")
        print()