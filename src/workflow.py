from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any

ALLOWED_STATES = {"INTAKE", "DRAFTED", "REVIEW_PENDING", "APPROVED", "REJECTED", "RECORDED"}
TRANSITIONS = {
    "INTAKE": {"DRAFTED"},
    "DRAFTED": {"REVIEW_PENDING"},
    "REVIEW_PENDING": {"APPROVED", "REJECTED"},
    "APPROVED": {"RECORDED"},
    "REJECTED": {"RECORDED"},
    "RECORDED": set(),
}
GENESIS_SHA256 = hashlib.sha256(b"GENESIS").hexdigest()


def _require_text(value: object, field_name: str) -> str:
    if type(value) is not str or not value.strip() or value != value.strip():
        raise ValueError(f"{field_name} must be a nonempty canonical string")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"{field_name} must not contain control characters")
    return value


@dataclass(init=False)
class Workflow:
    record_id: str
    _state: str = field(default="INTAKE", init=False, repr=False)
    _draft: str = field(default="", init=False, repr=False)
    _audit: list[dict[str, object]] = field(default_factory=list, init=False, repr=False)
    _idempotency: dict[str, dict[str, object]] = field(default_factory=dict, init=False, repr=False)

    def __init__(self, record_id: str) -> None:
        self.record_id = _require_text(record_id, "record_id")
        self._state = "INTAKE"
        self._draft = ""
        self._audit = []
        self._idempotency = {}

    @property
    def state(self) -> str:
        return self._state

    @property
    def draft(self) -> str:
        return self._draft

    @property
    def audit(self) -> list[dict[str, object]]:
        return [dict(event) for event in self._audit]

    @staticmethod
    def _fingerprint(operation: str, operation_input: dict[str, object]) -> str:
        try:
            canonical = json.dumps(
                {"input": operation_input, "operation": operation},
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            )
        except (TypeError, ValueError) as error:
            raise ValueError("operation input is not canonical JSON") from error
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _hash_event(event: dict[str, object]) -> str:
        body = {key: value for key, value in event.items() if key != "event_sha256"}
        canonical = json.dumps(body, allow_nan=False, separators=(",", ":"), sort_keys=True)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _event(
        self,
        key: str,
        action: str,
        next_state: str,
        actor: str,
        operation_input: dict[str, object],
        draft_update: str | None = None,
        review_basis: str | None = None,
    ) -> dict[str, object]:
        key = _require_text(key, "idempotency key")
        actor = _require_text(actor, "actor")
        operation_sha256 = self._fingerprint(action, operation_input)
        if key in self._idempotency:
            stored = self._idempotency[key]
            if stored["operation_sha256"] != operation_sha256:
                raise ValueError("idempotency key conflicts with a different operation or input")
            return dict(stored["event"])  # type: ignore[arg-type]
        if next_state not in ALLOWED_STATES or next_state not in TRANSITIONS[self._state]:
            raise ValueError(f"transition not allowed: {self._state} to {next_state}")

        sequence = len(self._audit) + 1
        previous_sha256 = self._audit[-1]["event_sha256"] if self._audit else GENESIS_SHA256
        event: dict[str, object] = {
            "action": action,
            "actor": actor,
            "from": self._state,
            "idempotency_key": key,
            "operation_sha256": operation_sha256,
            "previous_event_sha256": previous_sha256,
            "record_id": self.record_id,
            "sequence": sequence,
            "to": next_state,
        }
        if review_basis is not None:
            event["review_basis"] = review_basis
        event["event_sha256"] = self._hash_event(event)

        if draft_update is not None:
            self._draft = draft_update
        self._state = next_state
        self._audit.append(dict(event))
        self._idempotency[key] = {
            "event": dict(event),
            "operation_sha256": operation_sha256,
        }
        return dict(event)

    def create_draft(self, key: str, prospect: dict[str, Any]) -> dict[str, object]:
        required = {"company", "contact_role", "observed_need", "record_id"}
        if type(prospect) is not dict or set(prospect) != required:
            raise ValueError("intake schema mismatch")
        normalized = {field: _require_text(prospect[field], field) for field in required}
        if normalized["record_id"] != self.record_id:
            raise ValueError("intake record_id mismatch")
        draft = "Hello {role}, I noticed {need}. Would a short review be useful?".format(
            role=normalized["contact_role"], need=normalized["observed_need"]
        )
        return self._event(key, "draft_created", "DRAFTED", "draft-engine", normalized, draft_update=draft)

    def request_review(self, key: str) -> dict[str, object]:
        if not self._draft:
            raise ValueError("draft required")
        return self._event(key, "review_requested", "REVIEW_PENDING", "workflow", {})

    def caller_review_decision(self, key: str, reviewer: str, approved: bool) -> dict[str, object]:
        reviewer = _require_text(reviewer, "reviewer")
        if type(approved) is not bool:
            raise ValueError("approved must be a boolean")
        return self._event(
            key,
            "approval_recorded" if approved else "rejection_recorded",
            "APPROVED" if approved else "REJECTED",
            reviewer,
            {"approved": approved, "reviewer": reviewer},
            review_basis="caller_supplied_synthetic_review_no_identity_evidence",
        )

    def record_evidence(self, key: str) -> dict[str, object]:
        return self._event(key, "evidence_recorded", "RECORDED", "workflow", {})

    def verify_audit(self) -> bool:
        previous = GENESIS_SHA256
        for sequence, event in enumerate(self._audit, start=1):
            if (
                event.get("sequence") != sequence
                or event.get("record_id") != self.record_id
                or event.get("previous_event_sha256") != previous
                or event.get("event_sha256") != self._hash_event(event)
            ):
                return False
            previous = str(event["event_sha256"])
        return True

    def evidence(self) -> dict[str, object]:
        return {
            "audit": self.audit,
            "audit_integrity": "PASS" if self.verify_audit() else "BLOCKED",
            "draft": self._draft,
            "external_effects": [],
            "record_id": self.record_id,
            "review_identity_evidence": "not_collected",
            "state": self._state,
        }
