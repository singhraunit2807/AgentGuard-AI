import ast

CALL_RULES = {
    "eval": ("AST-001", "Dynamic evaluation", "HIGH"),
    "exec": ("AST-002", "Dynamic execution", "HIGH"),
    "os.system": ("AST-003", "System command execution", "HIGH"),
    "subprocess.run": ("AST-004", "External process execution", "HIGH"),
    "subprocess.Popen": ("AST-004", "External process execution", "HIGH"),
    "open": ("AST-005", "File access capability", "MEDIUM"),
    "os.remove": ("AST-006", "File deletion capability", "HIGH"),
    "shutil.rmtree": ("AST-006", "Directory deletion capability", "HIGH"),
    "requests.get": ("AST-007", "Network request capability", "MEDIUM"),
    "requests.post": ("AST-007", "Network request capability", "MEDIUM"),
    "socket.socket": ("AST-008", "Socket creation", "HIGH"),
    "pickle.loads": ("AST-009", "Unsafe deserialization potential", "HIGH"),
    "__import__": ("AST-010", "Dynamic import", "HIGH"),
    "importlib.import_module": ("AST-010", "Dynamic import", "HIGH"),
}


def resolve_name(node, aliases):
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)

    if isinstance(node, ast.Attribute):
        parent = resolve_name(node.value, aliases)
        if parent:
            return parent + "." + node.attr

    return None


def analyze_python_ast(source):
    if not isinstance(source, str):
        raise TypeError("Input must be text")

    if len(source.encode("utf-8")) > 65536:
        raise ValueError("Source exceeds size limit")

    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return {
            "status": "INVALID_SOURCE",
            "findings": [],
            "requires_review": True,
            "execution_enabled": False
        }

    aliases = {}
    findings = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                key = alias.asname or alias.name.split(".")[0]
                aliases[key] = (
                    alias.name if alias.asname else key
                )

        elif isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                for alias in node.names:
                    if alias.name != "*":
                        key = alias.asname or alias.name
                        aliases[key] = node.module + "." + alias.name

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue

        name = resolve_name(node.func, aliases)

        if name in CALL_RULES:
            rule_id, description, severity = CALL_RULES[name]

            findings.append({
                "rule_id": rule_id,
                "category": "python_ast",
                "matched_text": name,
                "description": description,
                "severity": severity,
                "line": node.lineno,
                "column": node.col_offset
            })

    findings.sort(key=lambda item: (
        item["line"], item["column"]
    ))

    return {
        "status": "PARSED",
        "findings": findings,
        "requires_review": bool(findings),
        "execution_enabled": False
    }
