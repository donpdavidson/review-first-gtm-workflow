#!/usr/bin/env python3
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.workflow import Workflow

prospect = json.loads((ROOT / "fixtures/prospect.json").read_text(encoding="utf-8"))
workflow = Workflow(prospect["record_id"])
workflow.create_draft("step-1", prospect)
workflow.request_review("step-2")
workflow.caller_review_decision("step-3", "reviewer-a", True)
workflow.record_evidence("step-4")
output = workflow.evidence()
(ROOT / "evidence").mkdir(exist_ok=True)
(ROOT / "evidence/example.json").write_text(
    json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
print(json.dumps(output, indent=2, sort_keys=True))
