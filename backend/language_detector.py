import os

# ── Supported language map ─────────────────────────────────────────────────────
EXTENSION_MAP = {
    # Python
    ".py":   "python",
    ".pyw":  "python",
    ".pyi":  "python",

    # JavaScript
    ".js":   "javascript",
    ".mjs":  "javascript",
    ".cjs":  "javascript",

    # TypeScript
    ".ts":   "typescript",
    ".tsx":  "typescript",

    # Java
    ".java": "java",

    # Go
    ".go":   "go",

    # Ruby
    ".rb":   "ruby",

    # PHP
    ".php":  "php",

    # C / C++
    ".c":    "c",
    ".cpp":  "cpp",
    ".h":    "c",

    # Shell
    ".sh":   "shell",
    ".bash": "shell",
    ".zsh":  "shell",

    # Config files (high risk — often contain secrets)
    ".env":       "env",
    ".yaml":      "yaml",
    ".yml":       "yaml",
    ".toml":      "toml",
    ".json":      "json",
    ".xml":       "xml",
    ".ini":       "ini",
    ".cfg":       "config",
    ".conf":      "config",
    ".properties":"config",
}

# ── What each language supports ────────────────────────────────────────────────
LANGUAGE_CAPABILITIES = {
    "python": {
        "bandit":      True,
        "ast_scanner": True,
        "entropy":     True,
        "regex":       True,
        "description": "Full scan — Bandit + AST + Entropy + Regex"
    },
    "javascript": {
        "bandit":      False,
        "ast_scanner": False,  # Python AST won't parse JS
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    "typescript": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    "java": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    "go": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    # Config files — regex only but very important
    # These are where secrets most commonly live
    "env": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex — HIGH RISK file type"
    },
    "yaml": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    "toml": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    "json": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Entropy + Regex"
    },
    # Fallback for anything unknown
    "unknown": {
        "bandit":      False,
        "ast_scanner": False,
        "entropy":     True,
        "regex":       True,
        "description": "Safe fallback — Entropy + Regex only"
    }
}

# ── Main detection function ────────────────────────────────────────────────────
def detect_language(filename: str) -> str:
    """
    Detects language from file extension.
    Returns language string — always returns something (never crashes).
    """
    if not filename:
        return "unknown"

    # Handle special filenames with no extension
    basename = os.path.basename(filename).lower()

    special_files = {
        ".env":           "env",
        ".env.local":     "env",
        ".env.production":"env",
        ".env.staging":   "env",
        ".env.test":      "env",
        "dockerfile":     "shell",
        "makefile":       "shell",
        "jenkinsfile":    "groovy",
        ".bashrc":        "shell",
        ".zshrc":         "shell",
    }

    if basename in special_files:
        return special_files[basename]
    
    if basename.startswith(".env"):
        return "env"

    # Standard extension detection
    _, ext = os.path.splitext(filename.lower())

    if not ext and basename.startswith("."):
    # Try matching the whole basename as if it were an extension
        return EXTENSION_MAP.get(basename, "unknown")

    return EXTENSION_MAP.get(ext, "unknown")

def get_capabilities(language: str) -> dict:
    """
    Returns what scanners should run for this language.
    """
    return LANGUAGE_CAPABILITIES.get(
        language,
        LANGUAGE_CAPABILITIES["unknown"]   # safe fallback
    )


def is_high_risk_file(filename: str) -> bool:
    """
    Some files are inherently high risk — .env, config files etc.
    Used to elevate severity of findings in these files.
    """
    HIGH_RISK = {".env", ".yaml", ".yml", ".toml", ".json", ".ini", ".cfg", ".conf"}
    basename  = os.path.basename(filename).lower()
    _, ext    = os.path.splitext(filename.lower())

    return ext in HIGH_RISK or basename.startswith(".env")


# ── Self test ──────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    test_files = [
        "config.py",
        "app.js",
        "service.ts",
        "Main.java",
        "server.go",
        ".env",
        ".env.production",
        "docker-compose.yml",
        "config.toml",
        "settings.json",
        "unknown_file.xyz",
        "Dockerfile",
        "",                    # empty filename edge case
        "noextension",         # no extension edge case
    ]

    print(f"{'Filename':<30} {'Language':<15} {'Scanners'}")
    print("-" * 75)

    for f in test_files:
        lang  = detect_language(f)
        caps  = get_capabilities(lang)
        hrisk = "⚠ HIGH RISK" if is_high_risk_file(f) else ""

        scanners = []
        if caps["regex"]:       scanners.append("regex")
        if caps["entropy"]:     scanners.append("entropy")
        if caps["ast_scanner"]: scanners.append("AST")
        if caps["bandit"]:      scanners.append("Bandit")

        print(f"  {(f or 'EMPTY'):<28} {lang:<15} {' + '.join(scanners)} {hrisk}")