#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "evidence"
EVIDENCE.mkdir(exist_ok=True)


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, check=False)


tests = run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"])
network = run([sys.executable, "scripts/no_network_proof.py"])
example = run([sys.executable, "scripts/example.py"])
try:
    network_result = json.loads(network.stdout)
except json.JSONDecodeError:
    network_result = {"status": "BLOCKED", "reason": "no-network proof did not emit JSON"}
source_hashes = {
    str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in sorted((ROOT / "src").rglob("*.py"))
}
test_count_match = re.search(r"Ran (\d+) tests?", tests.stderr)
test_count = int(test_count_match.group(1)) if test_count_match else None
checks = [
    {
        "command": "python3 -m unittest discover -s tests -v",
        "return_code": tests.returncode,
        "test_count": test_count,
        "status": "PASS" if tests.returncode == 0 else "BLOCKED",
    },
    {
        "command": "python3 scripts/no_network_proof.py",
        "return_code": network.returncode,
        "result": network_result,
        "status": "PASS" if network.returncode == 0 else "BLOCKED",
    },
    {
        "command": "python3 scripts/example.py",
        "return_code": example.returncode,
        "status": "PASS" if example.returncode == 0 else "BLOCKED",
    },
]
result = {
    "checks": checks,
    "external_effects": [],
    "repository": ROOT.name,
    "schema_version": 1,
    "source_sha256": source_hashes,
    "status": "PASS" if all(check["return_code"] == 0 for check in checks) else "BLOCKED",
}
serialized = json.dumps(result, indent=2, sort_keys=True) + "\n"
(EVIDENCE / "proof.json").write_text(serialized, encoding="utf-8")
print(serialized, end="")
raise SystemExit(0 if result["status"] == "PASS" else 1)
