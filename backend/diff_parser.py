import re
from dataclasses import dataclass

@dataclass
class DiffChunk:
    filename:    str
    line_number: int       # actual line number in the file
    content:     str       # the added line content (without the leading +)
    language:    str       # detected from filename

def parse_diff(diff_text: str) -> list[DiffChunk]:
    """
    Parses raw git diff output and extracts only ADDED lines.
    
    Git diff format looks like this:
    
    diff --git a/config.py b/config.py
    --- a/config.py
    +++ b/config.py
    @@ -1,4 +1,6 @@
     existing line (no change)
    -removed line
    +added line   ← we want ONLY these
    +another added line ← and these
    """
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from backend.language_detector import detect_language

    chunks       = []
    current_file = "unknown"
    current_line = 0          # tracks actual file line number

    for line in diff_text.splitlines():

        # ── Detect which file we're in ─────────────────────────────────────────
        # Line looks like: diff --git a/config.py b/config.py
        if line.startswith("diff --git"):
            match = re.search(r'b/(.+)$', line)
            if match:
                current_file = match.group(1).strip()
            continue

        # ── Skip file header lines ─────────────────────────────────────────────
        if line.startswith("--- ") or line.startswith("+++ "):
            continue

        # ── Parse hunk header to get starting line number ─────────────────────
        # Line looks like: @@ -1,4 +1,6 @@
        # The +1,6 means: new file starts at line 1, spans 6 lines
        if line.startswith("@@"):
            match = re.search(r'\+(\d+)', line)
            if match:
                # Subtract 1 because we increment before using
                current_line = int(match.group(1)) - 1
            continue

        # ── Track line numbers for context lines (unchanged) ──────────────────
        if line.startswith(" "):
            current_line += 1
            continue

        # ── Skip removed lines ─────────────────────────────────────────────────
        if line.startswith("-"):
            continue

        # ── This is an ADDED line — exactly what we want ──────────────────────
        if line.startswith("+"):
            current_line += 1
            content = line[1:]  # strip the leading + character

            # Skip empty lines and pure comment lines
            stripped = content.strip()
            if not stripped:
                continue
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            language = detect_language(current_file)

            chunks.append(DiffChunk(
                filename    = current_file,
                line_number = current_line,
                content     = content,
                language    = language
            ))

    return chunks


def group_chunks_by_file(chunks: list[DiffChunk]) -> dict[str, list[DiffChunk]]:
    """
    Groups diff chunks by filename.
    Returns dict: filename → [DiffChunk, ...]
    """
    grouped: dict[str, list[DiffChunk]] = {}
    for chunk in chunks:
        if chunk.filename not in grouped:
            grouped[chunk.filename] = []
        grouped[chunk.filename].append(chunk)
    return grouped


def reconstruct_code_from_chunks(chunks: list[DiffChunk]) -> tuple[str, dict[int, int]]:
    """
    Joins added lines into a single scannable string.
    Also returns a line mapping: reconstructed_line → original_file_line
    So when scanner says "issue at line 3", we know it's really line X in the file.
    """
    lines      = []
    line_map   = {}   # reconstructed line number → real file line number

    for i, chunk in enumerate(chunks, start=1):
        lines.append(chunk.content)
        line_map[i] = chunk.line_number

    return "\n".join(lines), line_map


# ── Self test ──────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    sample_diff = """diff --git a/config.py b/config.py
index 1234567..abcdefg 100644
--- a/config.py
+++ b/config.py
@@ -1,4 +1,8 @@
 import os
 
+AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'
+password = 'SuperSecret@123'
+
 existing_line = 'unchanged'
-old_removed_line = 'this gets removed'
+jwt_secret = 'my-signing-key-2024'
 
diff --git a/.env b/.env
index 0000000..1111111 100644
--- /dev/null
+++ b/.env
@@ -0,0 +1,3 @@
+DATABASE_URL=postgres://admin:p@ssw0rd@prod:5432/mydb
+API_KEY=my_fake_api_key_123
+APP_NAME=my-cool-app
"""

    chunks = parse_diff(sample_diff)

    print(f"Parsed {len(chunks)} added lines:\n")
    for c in chunks:
        print(f"  {c.filename}:{c.line_number}  →  {c.content.strip()}")

    print("\nGrouped by file:")
    grouped = group_chunks_by_file(chunks)
    for filename, file_chunks in grouped.items():
        print(f"\n  {filename} ({len(file_chunks)} added lines):")
        code, line_map = reconstruct_code_from_chunks(file_chunks)
        print(f"    Line map: {line_map}")