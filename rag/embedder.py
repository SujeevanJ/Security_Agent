import os
import requests
import lancedb
from tqdm import tqdm
from chunker import load_all_chunks

# ─────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────
OLLAMA_URL = "http://localhost:11434/api/embeddings"
EMBED_MODEL = "nomic-embed-text"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

KNOWLEDGE_PATH = os.path.join(BASE_DIR, "..", "knowledge")
DB_PATH = os.path.join(BASE_DIR, "..", "embeddings", "security_knowledge")

REQUEST_TIMEOUT = 30


# ─────────────────────────────────────────────────────────────
# EMBEDDING FUNCTION
# ─────────────────────────────────────────────────────────────
def get_embedding(text: str) -> list[float]:
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": EMBED_MODEL,
                "prompt": text
            },
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code != 200:
            raise Exception(f"Ollama error: {response.text}")

        data = response.json()

        if "embedding" not in data:
            raise Exception("No embedding returned")

        return data["embedding"]

    except Exception as e:
        raise Exception(f"Embedding failed: {e}")


# ─────────────────────────────────────────────────────────────
# BUILD VECTOR DATABASE
# ─────────────────────────────────────────────────────────────
def build_vector_database():
    print("🔍 Scanning knowledge directory...")
    print(f"Path: {os.path.abspath(KNOWLEDGE_PATH)}\n")

    chunks = load_all_chunks(KNOWLEDGE_PATH)

    if not chunks:
        print("❌ No chunks found. Check your knowledge/ folder.")
        return

    print(f"\n📦 Total chunks to embed: {len(chunks)}")

    # Connect DB
    print(f"\n🔌 Connecting to LanceDB at:\n{DB_PATH}\n")
    db = lancedb.connect(DB_PATH)

    print(f"🚀 Embedding with model: {EMBED_MODEL}")
    print("⏳ This may take several minutes...\n")

    data = []
    failed = 0

    for i, chunk in enumerate(tqdm(chunks, desc="Embedding")):
        try:
            vector = get_embedding(chunk["content"])

            data.append({
                "vector":   vector,
                "content":  chunk["content"],
                "domain":   chunk.get("domain", "unknown"),
                "severity": chunk.get("severity", "medium"),
                "standard": chunk.get("standard", "general"),
                "source":   chunk.get("source", "unknown"),
            })

        except Exception as e:
            failed += 1
            print(f"\n⚠️ Failed chunk {i}: {e}")
            continue

    print(f"\n✅ Successfully embedded: {len(data)}")
    print(f"⚠️ Failed: {failed}")

    if not data:
        print("❌ No data to store. Exiting.")
        return

    # ─────────────────────────────────────────────────────────
    # STORE IN LANCEDB
    # ─────────────────────────────────────────────────────────
    print("\n💾 Storing vectors in LanceDB...")

    table_name = "security_rules"

    if table_name in db.table_names():
        print("♻️ Rebuilding existing table...")
        db.drop_table(table_name)

    table = db.create_table(table_name, data=data)

    print("\n🎉 DONE!")
    print(f"Rows stored: {table.count_rows()}")
    print(f"Database location: {DB_PATH}")


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────
if __name__ == "__main__":
    build_vector_database()