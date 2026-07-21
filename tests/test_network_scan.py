from __future__ import annotations

import unittest

from scripts.no_network_proof import scan_source


class StaticNetworkRiskScanTests(unittest.TestCase):
    def test_safe_standard_library_source_has_no_findings(self) -> None:
        source = "import json\nfrom pathlib import Path\nprint(json.dumps({'path': str(Path('.'))}))\n"
        self.assertEqual(scan_source(source, "safe.py"), [])

    def test_import_call_dynamic_and_process_patterns_are_detected(self) -> None:
        source = """
import socket
from urllib import request
import importlib
import subprocess
__import__("http.client")
importlib.import_module("requests")
getattr(object(), "connect")()
eval("__import__('socket')")
subprocess.run(["curl", "target"])
"""
        findings = scan_source(source, "risky.py")
        kinds = {finding["kind"] for finding in findings}
        self.assertEqual(kinds, {
            "dynamic_code_network_risk",
            "dynamic_network_call",
            "dynamic_network_import",
            "network_import",
            "network_process_command",
        })

    def test_unresolved_dynamic_import_fails_closed(self) -> None:
        findings = scan_source("import importlib\nimportlib.import_module(module_name)\n", "dynamic.py")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "dynamic_import_unresolved")

    def test_malformed_python_is_a_finding(self) -> None:
        findings = scan_source("def broken(:\n", "broken.py")
        self.assertEqual(findings[0]["kind"], "parse_error")


if __name__ == "__main__":
    unittest.main()
