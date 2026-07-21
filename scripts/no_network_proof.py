#!/usr/bin/env python3
from __future__ import annotations

import ast
import json
from pathlib import Path

DENIED_IMPORTS = {
    "aiohttp", "asyncio_dgram", "ftplib", "grpc", "http", "httpcore", "httplib2",
    "httpx", "imaplib", "paramiko", "poplib", "requests", "socket", "smtplib",
    "telnetlib", "urllib", "urllib3", "websocket", "websockets", "xmlrpc",
}
DENIED_CALL_WORDS = {
    "connect", "connect_ex", "create_connection", "open_connection", "sendmail",
    "send_message", "start_server", "urlopen",
}
NETWORK_COMMANDS = {"curl", "ftp", "nc", "ncat", "scp", "sftp", "ssh", "telnet", "wget"}
PROCESS_CALLS = {"call", "check_call", "check_output", "popen", "run", "system"}
DYNAMIC_CODE_CALLS = {"compile", "eval", "exec"}
ROOT = Path(__file__).resolve().parents[1]


def call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def constant_string(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def string_literals(node: ast.AST) -> list[str]:
    return [child.value for child in ast.walk(node) if isinstance(child, ast.Constant) and isinstance(child.value, str)]


def scan_source(source: str, filename: str) -> list[dict[str, object]]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as error:
        return [{"file": filename, "kind": "parse_error", "line": error.lineno or 0, "value": "invalid_python"}]

    findings: list[dict[str, object]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_root = alias.name.split(".")[0]
                if imported_root in DENIED_IMPORTS:
                    findings.append({"file": filename, "kind": "network_import", "line": node.lineno, "value": alias.name})
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_root = node.module.split(".")[0]
            if imported_root in DENIED_IMPORTS:
                findings.append({"file": filename, "kind": "network_import", "line": node.lineno, "value": node.module})
        elif isinstance(node, ast.Call):
            name = call_name(node).lower()
            if name in DENIED_CALL_WORDS:
                findings.append({"file": filename, "kind": "network_call", "line": node.lineno, "value": name})

            is_dunder_import = isinstance(node.func, ast.Name) and node.func.id == "__import__"
            is_import_module = isinstance(node.func, ast.Attribute) and node.func.attr == "import_module"
            if is_dunder_import or is_import_module:
                imported = constant_string(node.args[0]) if node.args else None
                if imported is None:
                    findings.append({"file": filename, "kind": "dynamic_import_unresolved", "line": node.lineno, "value": name})
                elif imported.split(".")[0] in DENIED_IMPORTS:
                    findings.append({"file": filename, "kind": "dynamic_network_import", "line": node.lineno, "value": imported})

            if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
                attribute = constant_string(node.args[1])
                if attribute and attribute.lower() in DENIED_CALL_WORDS:
                    findings.append({"file": filename, "kind": "dynamic_network_call", "line": node.lineno, "value": attribute.lower()})

            if name in DYNAMIC_CODE_CALLS and node.args:
                literals = " ".join(string_literals(node.args[0])).casefold()
                risky_words = sorted(
                    word for word in DENIED_IMPORTS | DENIED_CALL_WORDS
                    if word in literals
                )
                if risky_words:
                    findings.append({
                        "file": filename,
                        "kind": "dynamic_code_network_risk",
                        "line": node.lineno,
                        "value": ",".join(risky_words),
                    })

            if name in PROCESS_CALLS and node.args:
                words = {
                    literal.strip().split()[0].lower()
                    for literal in string_literals(node.args[0])
                    if literal.strip()
                }
                for command in sorted(words & NETWORK_COMMANDS):
                    findings.append({
                        "file": filename,
                        "kind": "network_process_command",
                        "line": node.lineno,
                        "value": command,
                    })
    return findings


def scan_repository(root: Path) -> dict[str, object]:
    findings: list[dict[str, object]] = []
    scanned_files: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        rel = str(path.relative_to(root))
        scanned_files.append(rel)
        findings.extend(scan_source(path.read_text(encoding="utf-8"), rel))
    return {
        "status": "PASS" if not findings else "BLOCKED",
        "method": "bounded static network-risk AST scan of every repository Python file",
        "files_scanned": len(scanned_files),
        "scanned_files": scanned_files,
        "network_risk_findings": findings,
        "limitation": "This scan covers reviewed Python files and selected obvious static patterns. It is not a runtime impossibility proof and cannot cover future, generated, native, or externally supplied code.",
    }


def main() -> int:
    result = scan_repository(ROOT)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
