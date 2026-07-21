from __future__ import annotations

import copy
import json
from pathlib import Path
import unittest

from src.workflow import GENESIS_SHA256, Workflow

ROOT = Path(__file__).resolve().parents[1]


class WorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.prospect = json.loads((ROOT / "fixtures/prospect.json").read_text(encoding="utf-8"))
        self.workflow = Workflow(self.prospect["record_id"])

    def snapshot(self) -> dict[str, object]:
        return copy.deepcopy(self.workflow.__dict__)

    def move_to_review(self) -> None:
        self.workflow.create_draft("draft", self.prospect)
        self.workflow.request_review("review")

    def test_approved_path_records_without_external_effects(self) -> None:
        self.move_to_review()
        self.workflow.caller_review_decision("decision", "reviewer-a", True)
        self.workflow.record_evidence("record")
        evidence = self.workflow.evidence()
        self.assertEqual(evidence["state"], "RECORDED")
        self.assertEqual(evidence["audit_integrity"], "PASS")
        self.assertEqual(evidence["external_effects"], [])

    def test_rejected_fixture_path_is_recordable(self) -> None:
        prospect = json.loads((ROOT / "fixtures/rejected-prospect.json").read_text(encoding="utf-8"))
        workflow = Workflow(prospect["record_id"])
        workflow.create_draft("draft", prospect)
        workflow.request_review("review")
        event = workflow.caller_review_decision("decision", "reviewer-b", False)
        workflow.record_evidence("record")
        self.assertEqual(event["action"], "rejection_recorded")
        self.assertEqual(workflow.evidence()["state"], "RECORDED")

    def test_exact_replay_is_deterministic_without_duplicate(self) -> None:
        first = self.workflow.create_draft("same", self.prospect)
        self.workflow.request_review("next")
        second = self.workflow.create_draft("same", self.prospect)
        self.assertEqual(first, second)
        self.assertEqual(len(self.workflow.audit), 2)
        self.assertTrue(self.workflow.verify_audit())

    def test_review_is_required(self) -> None:
        self.workflow.create_draft("draft", self.prospect)
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "transition not allowed"):
            self.workflow.caller_review_decision("decision", "reviewer-a", True)
        self.assertEqual(self.workflow.__dict__, before)

    def test_unknown_or_malformed_intake_blocks_without_mutation(self) -> None:
        cases: list[object] = [
            {**self.prospect, "extra": "unexpected"},
            {**self.prospect, "company": ""},
            {**self.prospect, "contact_role": True},
            {**self.prospect, "observed_need": " padded "},
            {**self.prospect, "record_id": "OTHER"},
            [],
        ]
        for bad in cases:
            with self.subTest(bad=bad):
                before = self.snapshot()
                with self.assertRaises(ValueError):
                    self.workflow.create_draft("draft", bad)  # type: ignore[arg-type]
                self.assertEqual(self.workflow.__dict__, before)

    def test_boolean_and_empty_reviewer_values_block_without_mutation(self) -> None:
        self.move_to_review()
        for reviewer, approved, message in (
            ("reviewer-a", "yes", "approved must be a boolean"),
            ("", True, "reviewer must be a nonempty canonical string"),
            (" reviewer-a", True, "reviewer must be a nonempty canonical string"),
            (True, True, "reviewer must be a nonempty canonical string"),
        ):
            with self.subTest(reviewer=reviewer, approved=approved):
                before = self.snapshot()
                with self.assertRaisesRegex(ValueError, message):
                    self.workflow.caller_review_decision("decision", reviewer, approved)  # type: ignore[arg-type]
                self.assertEqual(self.workflow.__dict__, before)

    def test_idempotency_key_is_strictly_validated(self) -> None:
        for key in ("", " key", "key ", True, 7, None):
            with self.subTest(key=key):
                before = self.snapshot()
                with self.assertRaisesRegex(ValueError, "idempotency key must be a nonempty canonical string"):
                    self.workflow.create_draft(key, self.prospect)  # type: ignore[arg-type]
                self.assertEqual(self.workflow.__dict__, before)

    def test_cross_operation_key_reuse_fails_closed(self) -> None:
        self.workflow.create_draft("same", self.prospect)
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "idempotency key conflicts"):
            self.workflow.request_review("same")
        self.assertEqual(self.workflow.__dict__, before)

    def test_changed_payload_key_reuse_fails_closed(self) -> None:
        self.workflow.create_draft("same", self.prospect)
        changed = dict(self.prospect)
        changed["observed_need"] = "a different synthetic need"
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "idempotency key conflicts"):
            self.workflow.create_draft("same", changed)
        self.assertEqual(self.workflow.__dict__, before)

    def test_actor_or_decision_mismatch_key_reuse_fails_closed(self) -> None:
        self.move_to_review()
        original = self.workflow.caller_review_decision("same", "reviewer-a", True)
        for reviewer, approved in (("reviewer-b", True), ("reviewer-a", False)):
            with self.subTest(reviewer=reviewer, approved=approved):
                before = self.snapshot()
                with self.assertRaisesRegex(ValueError, "idempotency key conflicts"):
                    self.workflow.caller_review_decision("same", reviewer, approved)
                self.assertEqual(self.workflow.__dict__, before)
        self.assertEqual(self.workflow.caller_review_decision("same", "reviewer-a", True), original)

    def test_failed_transition_leaves_all_state_unchanged(self) -> None:
        self.workflow.create_draft("first", self.prospect)
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, "transition not allowed"):
            self.workflow.create_draft("second", self.prospect)
        self.assertEqual(self.workflow.__dict__, before)

    def test_audit_events_form_and_verify_a_hash_chain(self) -> None:
        first = self.workflow.create_draft("draft", self.prospect)
        second = self.workflow.request_review("review")
        self.assertEqual(first["previous_event_sha256"], GENESIS_SHA256)
        self.assertEqual(second["previous_event_sha256"], first["event_sha256"])
        self.assertTrue(self.workflow.verify_audit())

    def test_returned_event_and_evidence_cannot_mutate_internal_audit(self) -> None:
        event = self.workflow.create_draft("draft", self.prospect)
        event["actor"] = "changed"
        evidence = self.workflow.evidence()
        evidence["audit"][0]["actor"] = "changed-again"  # type: ignore[index]
        self.assertEqual(self.workflow.audit[0]["actor"], "draft-engine")
        self.assertTrue(self.workflow.verify_audit())

    def test_hashes_are_deterministic_across_instances(self) -> None:
        other = Workflow(self.prospect["record_id"])
        one = self.workflow.create_draft("draft", self.prospect)
        two = other.create_draft("draft", self.prospect)
        self.assertEqual(one["operation_sha256"], two["operation_sha256"])
        self.assertEqual(one["event_sha256"], two["event_sha256"])

    def test_review_is_explicitly_caller_supplied(self) -> None:
        self.move_to_review()
        event = self.workflow.caller_review_decision("decision", "reviewer-a", True)
        self.assertEqual(event["review_basis"], "caller_supplied_synthetic_review_no_identity_evidence")
        self.assertEqual(self.workflow.evidence()["review_identity_evidence"], "not_collected")

    def test_no_send_capability_or_delivery_state_exists(self) -> None:
        self.assertFalse(hasattr(self.workflow, "send"))
        self.assertNotIn("SENT", {self.workflow.state})

    def test_constructor_rejects_malformed_record_id_and_state_injection(self) -> None:
        for record_id in ("", " padded ", True, 7, None):
            with self.subTest(record_id=record_id):
                with self.assertRaises(ValueError):
                    Workflow(record_id)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            Workflow("SYNTH-PROSPECT-001", state="APPROVED")  # type: ignore[call-arg]


if __name__ == "__main__":
    unittest.main()
