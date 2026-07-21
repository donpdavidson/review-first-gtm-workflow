# Review-First GTM Workflow

A synthetic Python workflow engine for prospect intake, draft handoff, caller-supplied review, fingerprint-bound idempotency, and chained audit evidence. It intentionally stops before delivery.

## Problem

Sales workflows need useful drafting and traceability without turning a draft into an external action. This example makes review a required state transition and excludes any send capability.

## Architecture

```mermaid
stateDiagram-v2
  [*] --> INTAKE
  INTAKE --> DRAFTED: create local draft
  DRAFTED --> REVIEW_PENDING: request review
  REVIEW_PENDING --> APPROVED: caller records synthetic approval
  REVIEW_PENDING --> REJECTED: caller records synthetic rejection
  APPROVED --> RECORDED: record local evidence
  REJECTED --> RECORDED: record local evidence
  RECORDED --> [*]
```

There is no delivery state, network adapter, or send method.

## Setup

Requirements: Python 3.11 or newer.

```bash
python3 -m unittest discover -s tests -v
```

There are no third-party dependencies. See `DEPENDENCIES.md`.

## Example

```bash
python3 scripts/example.py
```

The example reads a fictional prospect, creates a local draft, records a caller-supplied synthetic review decision, and writes deterministic evidence. It does not verify reviewer identity. Each key is bound to the exact operation and canonical inputs. Exact replay returns a copy of the original event without a duplicate transition. Cross-operation reuse, changed payloads, changed reviewer labels, and changed decisions are rejected before mutation.

## Proof command

```bash
python3 scripts/proof.py
```

Machine-readable proof is written to `evidence/proof.json` and workflow evidence to `evidence/example.json`.

## Limitations

- Draft text is template-based and is not a recommendation.
- Reviewer labels and decisions are supplied by the caller. No identity evidence is collected or verified.
- Audit event hashes include the previous event hash. Returned events and evidence are copies, and `verify_audit()` checks sequence, record, previous hash, and event hash. The in-memory chain is still a demonstration and not a durable or tamper-proof ledger.
- Idempotency fingerprints bind the operation and inputs only within one in-memory workflow instance.
- The engine does not integrate with a CRM, mailbox, social platform, or queue.

## Privacy and safety boundary

All companies, people, and records are fictional. Every reviewed Python file passes the bounded static network-risk scan. No URL, credential, production schema, external identifier, or send path is included. This is bounded static evidence, not proof of runtime impossibility. The terminal state records evidence locally and cannot deliver a message.
