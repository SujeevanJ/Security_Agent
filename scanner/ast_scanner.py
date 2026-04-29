import ast
import re
from dataclasses import dataclass, field

@dataclass
class ASTFinding:
    line_number:   int
    node_type:     str        # assignment / dict_key / function_arg / class_attr
    variable_name: str
    value_preview: str        # redacted value
    raw_value:     str        # full value — kept internally for scorer
    severity:      str
    reason:        str
    context:       str        # e.g. "inside function login()" or "top-level"

# ── Variable name signals ──────────────────────────────────────────────────────
# Maps signal words in variable names → suspicion level
CRITICAL_NAME_SIGNALS = {
    "secret", "password", "passwd", "pwd", "token",
    "api_key", "apikey", "auth", "private_key",
    "signing_key", "encryption_key", "jwt_secret",
    "session_secret", "master_key", "access_token",
    "refresh_token", "client_secret", "app_secret",
    "webhook_secret", "oauth_secret", "private",
    "credential", "credentials", "passphrase",
    "secret_key",   # Django's SECRET_KEY etc
}

HIGH_NAME_SIGNALS = {
    "key", "pass", "hash", "salt", "seed", "pin",
    "signature", "cert", "certificate", "oauth",
    "bearer", "authorization", "access_key",
    "db_password", "database_password",
}

MEDIUM_NAME_SIGNALS = {
    "config", "setting", "connection", "conn_str",
    "dsn", "url", "endpoint", "connection_string",
}

# ── Minimum value length worth flagging ───────────────────────────────────────
MIN_VALUE_LENGTH = 6

# ── Values that are obviously safe regardless of variable name ─────────────────
SAFE_VALUE_PATTERNS = [
    r"^os\.environ",
    r"^getenv\(",
    r"^environ\[",
    r"^config\.",
    r"^settings\.",
    r"^vault\.",
    r"^None$",
    r"^True$",
    r"^False$",
    r"^\d+$",                        # pure integer
    r"^[a-zA-Z_][a-zA-Z0-9_]*$",    # looks like a variable name
]

# ── Helper functions ───────────────────────────────────────────────────────────
def get_name_severity(name: str) -> tuple[str, str]:
    name_lower = name.lower().replace("-", "_")
    for signal in CRITICAL_NAME_SIGNALS:
        if signal in name_lower:
            return "critical", f"variable name '{name}' is a known secret indicator (matched: '{signal}')"
    for signal in HIGH_NAME_SIGNALS:
        if signal in name_lower:
            return "high", f"variable name '{name}' suggests sensitive data (matched: '{signal}')"
    for signal in MEDIUM_NAME_SIGNALS:
        if signal in name_lower:
            return "medium", f"variable name '{name}' may contain configuration credentials"
    return "none", ""

def redact_value(value: str) -> str:
    if len(value) <= 6:
        return "***"
    return value[:3] + "***" + value[-2:]

def is_safe_value(value: str) -> bool:
    if not value or len(str(value)) < MIN_VALUE_LENGTH:
        return True
    value_str = str(value)
    for pattern in SAFE_VALUE_PATTERNS:
        if re.match(pattern, value_str, re.IGNORECASE):
            return True
    return False

def get_context_description(node: ast.AST, parents: list) -> str:
    for parent in reversed(parents):
        if isinstance(parent, ast.FunctionDef):
            return f"inside function '{parent.name}()'"
        if isinstance(parent, ast.ClassDef):
            return f"inside class '{parent.name}'"
        if isinstance(parent, ast.AsyncFunctionDef):
            return f"inside async function '{parent.name}()'"
    return "module level (top of file)"

def get_ast_value(node: ast.AST):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return None  # f-strings — skip
    return None

# ── AST visitor ───────────────────────────────────────────────────────────────
class SecurityVisitor(ast.NodeVisitor):

    def __init__(self):
        self.findings: list[ASTFinding]  = []
        self._parent_stack: list[ast.AST] = []

    def _push(self, node): self._parent_stack.append(node)
    def _pop(self):         self._parent_stack.pop()

    def generic_visit(self, node):
        self._push(node)
        super().generic_visit(node)
        self._pop()

    # ── Pattern 1: Simple assignment — secret = "value" ───────────────────────
    def visit_Assign(self, node: ast.Assign):
        for target in node.targets:
            self._check_assignment(target, node.value, node.lineno)
        self.generic_visit(node)

    # ── Pattern 2: Annotated assignment — secret: str = "value" ───────────────
    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value:
            self._check_assignment(node.target, node.value, node.lineno)
        self.generic_visit(node)

    # ── Pattern 3: Dictionary literals — {"secret": "value"} ──────────────────
    def visit_Dict(self, node: ast.Dict):
        for key, val in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                key_str = key.value
                raw_val = get_ast_value(val)
                if raw_val and isinstance(raw_val, str):
                    self._evaluate(
                        var_name  = key_str,
                        raw_value = raw_val,
                        line_num  = node.lineno,
                        node_type = "dict_key"
                    )
        self.generic_visit(node)

    # ── Pattern 4: Function calls — connect(password="secret") ────────────────
    def visit_Call(self, node: ast.Call):
        for keyword in node.keywords:
            if keyword.arg:
                raw_val = get_ast_value(keyword.value)
                if raw_val and isinstance(raw_val, str):
                    self._evaluate(
                        var_name  = keyword.arg,
                        raw_value = raw_val,
                        line_num  = node.lineno,
                        node_type = "function_arg"
                    )
        self.generic_visit(node)

    # ── Pattern 5: Class-level attributes ─────────────────────────────────────
    def visit_ClassDef(self, node: ast.ClassDef):
        for item in ast.walk(node):
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name):
                        raw_val = get_ast_value(item.value)
                        if raw_val and isinstance(raw_val, str):
                            self._evaluate(
                                var_name  = target.id,
                                raw_value = raw_val,
                                line_num  = item.lineno,
                                node_type = "class_attr"
                            )
        self.generic_visit(node)

    # ── Core evaluation logic ──────────────────────────────────────────────────
    def _check_assignment(self, target: ast.AST, value_node: ast.AST, line_num: int):
        raw_val = get_ast_value(value_node)
        if not raw_val or not isinstance(raw_val, str):
            return

        if isinstance(target, ast.Name):
            self._evaluate(target.id, raw_val, line_num, "variable")

        # Handle tuple unpacking: a, b = "x", "secret"
        elif isinstance(target, ast.Tuple):
            if isinstance(value_node, ast.Tuple):
                for t, v in zip(target.elts, value_node.elts):
                    if isinstance(t, ast.Name):
                        rv = get_ast_value(v)
                        if rv and isinstance(rv, str):
                            self._evaluate(t.id, rv, line_num, "tuple_unpack")

        # Handle subscript: config["secret"] = "value"
        elif isinstance(target, ast.Subscript):
            key = None
            if isinstance(target.slice, ast.Constant):
                key = str(target.slice.value)
            if key:
                self._evaluate(key, raw_val, line_num, "subscript_assign")

    def _evaluate(self, var_name: str, raw_value: str, line_num: int, node_type: str):
        if is_safe_value(raw_value):
            return

        name_severity, name_reason = get_name_severity(var_name)
        if name_severity == "none":
            # No name signal — still check if the value looks secret-like
            value_lower = raw_value.lower()
            secret_words = ["secret", "password", "token", "key", "private", "auth"]
            if not any(w in value_lower for w in secret_words):
                return  # Neither name nor value suggests a secret
            name_severity = "medium"
            name_reason   = f"value contains sensitive keyword"

        context = get_context_description(None, self._parent_stack)

        self.findings.append(ASTFinding(
            line_number   = line_num,
            node_type     = node_type,
            variable_name = var_name,
            value_preview = redact_value(raw_value),
            raw_value     = raw_value,
            severity      = name_severity,
            reason        = name_reason,
            context       = context
        ))

# ── Main scan function ─────────────────────────────────────────────────────────
def scan_with_ast(source_code: str) -> list[ASTFinding]:
    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        # Not valid Python — return empty (JS/TS handled separately)
        return []

    visitor = SecurityVisitor()
    visitor.visit(tree)
    return visitor.findings

# ── Utility: pretty-print the AST structure for debugging ─────────────────────
def dump_ast(source_code: str, indent: int = 2) -> str:
    try:
        tree = ast.parse(source_code)
        return ast.dump(tree, indent=indent)
    except SyntaxError as e:
        return f"SyntaxError: {e}"

# ── Quick self-test ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    test_code = '''
import os

# Safe — already using env vars
DB_URL = os.environ.get("DATABASE_URL")

# Pattern 1: simple variable assignment
SECRET_KEY    = "my-very-secret-signing-key-2024"
password      = "Hunter2!@#"
normal_var    = "hello world this is fine"
api_key       = "xK9mN2pQ7rT4vW1yA6bD3fH8jL5nP0sU"

# Pattern 2: dict literal
config = {
    "jwt_secret": "supersecretjwtkey123",
    "db_name":    "myapp_production",
    "timeout":    30,
}

# Pattern 3: function call with keyword arg
engine = create_engine(
    "postgresql://localhost/mydb",
    password="dbPassword@2024",
    pool_size=5,
)

# Pattern 4: class attribute
class Settings:
    SECRET_KEY       = "django-insecure-abc123xyz456"
    DATABASE_PASSWORD = "prod-db-pass-2024"
    DEBUG            = False

# Pattern 5: annotated assignment
jwt_secret: str = "aBcDeFgHiJkLmNoPqRsTuVwXyZ"

# Pattern 6: subscript assignment
app_config = {}
app_config["api_key"] = "real-api-key-value-123abc"
'''

    results = scan_with_ast(test_code)
    print(f"AST Scanner found {len(results)} issues:\n")
    for r in results:
        print(f"  Line {r.line_number:>3} | {r.severity.upper():<8} | [{r.node_type}]")
        print(f"           Variable: {r.variable_name}")
        print(f"           Value:    {r.value_preview}")
        print(f"           Reason:   {r.reason}")
        print(f"           Context:  {r.context}")
        print()