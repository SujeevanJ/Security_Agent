import os
import ast
import sys

def get_stdlib_modules():
    if sys.version_info >= (3, 10):
        return sys.stdlib_module_names
    return set()

stdlib = get_stdlib_modules()

def find_imports(dir_path):
    imports = set()
    for root, _, files in os.walk(dir_path):
        if 'node_modules' in root or '.venv' in root or '__pycache__' in root:
            continue
        for file in files:
            if file.endswith('.py'):
                filepath = os.path.join(root, file)
                try:
                    with open(filepath, 'r', encoding='utf-8') as f:
                        tree = ast.parse(f.read(), filename=filepath)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                imports.add(alias.name.split('.')[0])
                        elif isinstance(node, ast.ImportFrom):
                            if node.module:
                                imports.add(node.module.split('.')[0])
                except Exception as e:
                    pass
    return imports

project_imports = find_imports('.')

external_imports = set()
for imp in project_imports:
    if imp not in stdlib and imp not in sys.builtin_module_names and imp != "scanner" and imp != "backend" and imp != "rag":
        external_imports.add(imp)

print("Found external top-level imports:")
for imp in sorted(external_imports):
    print(f"- {imp}")
