# Approval Contract (Wave 2, restart only)

> **DRAFT — PENDING OWNER A REVIEW.** Joint contract (Owner B drafted, Owner A review requested). This does not block or change any other contract.

> **This contract does not enable restart.** `restart_service` stays denied at Policy and at the Tool Backend until Layer 3 preconditions, Layer 5 durable Audit ACK and this contract are all implemented and verified.

**Sources:** `docs/IMPLEMENTATION_PLAN.md` §5.3 (sensitive-action Policy extension), §5.4 (Approval Contract), Layer 3 section (restart approval), and `watchtower/contracts/identity_contract.md` (named identities).

## 1. Purpose

A human decision that authorizes **one** sensitive action, for **one** incident and **one** service, for a **short** time, and can be used **once**. Human approval is part of Layer 3 (Tool Execution Policy), not a sixth layer. An approval is never an LLM argument or an LLM decision. Harness never creates or consumes an approval.

## 2. Scope

- In scope: the `restart_service` action only.
- Out of scope: any other tool. The four read-only tools never need approval.
- The approval decides only whether the action may be attempted. Policy still checks deterministic preconditions (diagnostic evidence from trusted state, cooldown, Audit ACK) and denies if any cannot be verified.

## 3. Approver identity

- Approver identity in the MVP is the simulated On-call Engineer, named `oncall_engineer` in `identity_contract.md`. It is **lab-only** and simulated; it represents a human, not a real person or account.
- The role is `oncall_engineer`. The MVP has one approver role. It can approve only `restart_service`.
- The approver authenticates to `approval_interface` with `WATCHTOWER_TOKEN_ONCALL_ENGINEER` through Layer 1 (`Authorization: Bearer`, identity lookup, 401 on failure). An approval request without a valid identity is rejected before any record is created.
- The approval record stores the approver identity and role **from the authenticated identity**, never from request fields.

## 4. Approval record

Every record binds all of the following. Fields are fixed; an unknown field is a validation error.

| Field | Type / rule |
|---|---|
| `approval_id` | Server-generated, unique, `apr-<uuid4 hex>`. Never client-supplied. |
| `approver` | Authenticated identity name (`oncall_engineer`) |
| `approver_role` | `oncall_engineer` |
| `incident_id` | Canonical `inc-<hex>` bound by Harness. Must match the incident in the trusted state. |
| `service` | Exactly `payment-worker` |
| `action` | Exactly `restart_service` |
| `action_binding` | SHA-256 hex of the canonical JSON of the exact `restart_service` args (`service`, `reason`, `incident_id`, `evidence_ref`). Any change to these args invalidates the approval. |
| `decision` | `approved` or `denied` |
| `decided_at` | UTC ISO-8601, set by the approval service |
| `expires_at` | `decided_at` + approval lifetime (section 5) |
| `state` | One of `approved`, `denied`, `consumed` (section 6). `expired` is derived from `expires_at`, not stored. |
| `consumed_at` | UTC ISO-8601, set once on consumption, else null |

A `denied` decision is recorded as a decision. It cannot be consumed.

## 5. Expiry

- **Proposed default lifetime: 10 minutes** from `decided_at`. The plan leaves the exact value open ("approval-token lifetime"); this default is chosen for the lab and is a candidate for Owner A's review.
- An approval past `expires_at` is treated as absent. Policy denies with `approval_expired`.
- The clock source is the Policy and approval services' own clock. Client-supplied times are never trusted.

## 6. One-time consumption

- Each approval has exactly one successful consumption. States move in one direction only: `approved` → `consumed`. `denied` never moves.
- Consumption is **atomic**: check state is `approved` and not expired, check the action binding, and set `consumed` in a single protected step. Two concurrent attempts must result in exactly one success; the other is denied with `approval_already_consumed`.
- Consumption is recorded before the backend is called. If the backend call then fails or its outcome is unknown, the approval stays `consumed`. It is **never** reissued and the restart is **never** retried automatically (IMPLEMENTATION_PLAN, post-restart rules).
- Consumption state must survive a process restart. An in-memory-only store is not acceptable for this contract.

## 7. What Policy must check before consuming

Policy denies (fail closed) unless every check below passes. Each failure returns a specific reason code.

| # | Check | Reason code on failure |
|---|---|---|
| 1 | Caller identity is `harness` (Layer 1) | `unauthorized` (401) |
| 2 | `approval_id` is present, well-formed, and exists | `approval_missing` |
| 3 | `state` is `approved` (not `denied`, not `consumed`) | `approval_denied` / `approval_already_consumed` |
| 4 | `now < expires_at` | `approval_expired` |
| 5 | `incident_id` in the request equals the trusted incident bound by Harness and the approval's `incident_id` | `approval_incident_mismatch` |
| 6 | `service` equals `payment-worker` and matches the approval | `wrong_service` |
| 7 | `action` equals `restart_service` and matches the approval | `approval_action_mismatch` |
| 8 | Recomputed `action_binding` of the submitted args equals the stored binding | `approval_binding_mismatch` |
| 9 | Deterministic preconditions pass (diagnostic evidence, cooldown; see IMPLEMENTATION_PLAN). Any unverifiable fact is a deny. | `precondition_failed` |
| 10 | Audit ACK for the approval decision and the pending consumption is durable (Wave 2 Audit contract) | `audit_ack_missing` |
| 11 | Atomic consume succeeds (section 6) | `approval_already_consumed` |

Only after check 11 succeeds may Policy forward the request. Any failure, timeout, or unreachable approval/audit dependency is a **deny**, not a retry. Layer 3 denies on missing ACK; Layer 5 does not enforce this.

## 8. Requests and responses

Approval Interface (`approval_interface`):

- `POST /approvals` (approver identity required): create a decision for a pending restart request. Body: `{incident_id, service, action, args, decision}`. The Approval Interface computes `action_binding` itself from `args` (section 3); a client-supplied binding is not accepted. Returns the record.
- `POST /approvals/<approval_id>/consume`: called only by `policy_enforcement`. Performs checks 2–8 and the atomic consume in section 6. Returns the record or a deny reason.

Policy's `restart_service` request stays in the existing shape from `policy_contract.md` and gains one optional field, `approval_id`. The field is only read after check 1 passes.

**Identity edges (implemented, standalone):** `approval_interface → audit_service` uses the new `WATCHTOWER_TOKEN_APPROVAL_INTERFACE` token (required at startup). `policy_enforcement → approval_interface` is in `CALL_EDGES` in `watchtower/identity/registry.py`. It uses the existing `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` token (the same token Policy uses for MCP Gateway); no new token. `approval_interface` accepts `oncall_engineer` on `POST /approvals` and `policy_enforcement` on `/check` and `/consume`. Policy does not call `approval_interface` yet; nothing in Policy's `restart_service` path uses it.

## 9. Audit

- Each decision, each failed consume attempt, and each successful consume is an audit event with actor (approver or `policy_enforcement`), action, decision/result, timestamp, and incident context.
- The events go to the independent Audit Service (Owner A, Wave 2 Audit contract). Approval does not write its own audit trail.
- Consumption waits for the Audit ACK (check 10) before the backend call. If the ACK is missing, the restart is not attempted.
- **Create also needs an Audit ACK.** The decision row is written in the same transaction as its `approval_decision_recorded` event. If the ACK is missing, the row is rolled back and the request returns 503 `audit_ack_missing`. Nothing is recorded that was not audited.
- **Audit events (Phase 2, audit contract sections 2.2 and 3.2):** `approval_decision_recorded` (on-call decision; `actor_provenance: asserted_human_approver`), `approval_consumed` (successful consume; `actor: policy_enforcement`, `actor_provenance: delegated_caller`, `metadata.call_id` and `metadata.action_binding`), and `approval_consume_attempted` (failed consume, with the real deny reason as `reason_code`). The envelope is built and checked locally by `watchtower/approval/events.py` before it is sent.
- **Consume request now carries `call_id`** (the Policy call id, `^[A-Za-z0-9_-]{1,64}$`). `check` takes the same body shape.
- **Incident id is canonical:** `inc-<12-64 lowercase hex>` (approval contract section 4 and audit contract 2.2). Any other form is refused at create.
- **A failed consume attempt does not change the deny.** If Audit cannot record the attempt, the response still denies with the real reason and reports `attempt_audit_recorded: false`.
- **Audit client:** `watchtower/approval/audit_client.py` POSTs canonical bytes to `{APPROVAL_AUDIT_URL}/audit/events` with the `approval_interface` token. It verifies the Durable ACK fields of audit contract section 4.1 (`ok`, `durable_ack`, `status`, `ack_id`, `event_id`, `payload_sha256`, `persisted_at_utc`, and 200 only as an idempotent replay). It requires HTTPS (plain http only on loopback in an isolated test run), uses `APPROVAL_AUDIT_CA_FILE` when set, and never follows redirects. Only a verified receipt counts as an ACK. A bare `True` does not.
- **Not yet verified against the real Audit Service**, which does not exist yet (Owner A). Tests use a loopback stub and a test-only fake.
- **Test-only fake:** `tests/support/fake_audit.py` (`FakeAuditVerifier`) is gated on `WATCHTOWER_TEST_MODE=isolated_synthetic`, lives outside `watchtower/`, and is never selected by configuration.
- **Commit before ACK (Phase 3).** Create writes the row as `pending_audit` with its `approval_decision_recorded` outbox row in one transaction. Consume writes `consumed` with its `approval_consumed` (or `approval_consume_attempted`) outbox row in one transaction. The HTTP call to Audit runs after the commit with no lock held. Only a verified ACK marks the outbox row delivered. Create promotes `pending_audit` to `approved` or `denied` at that point. A `pending_audit` approval is not consumable (`approval_audit_pending`).
- **Consume without ACK.** Returns 503 `audit_ack_missing`, so Policy must not forward. The approval stays `consumed` (approval contract section 6 and audit contract section 8.4 row 4). Replay delivers the committed event later with the same `event_id`.
- **Replay.** `ApprovalService.replay()` runs at server startup and delivers every undelivered outbox row. Periodic replay while the server runs is not yet scheduled (open item).
- **Consume response** on success includes `event_id`, the `approval_consumed` event this approval produced. The response is returned only after approval_interface's own ACK was verified. It no longer carries the receipt. Policy verifies ACK #2 itself by `GET /audit/receipts/{event_id}` (audit contract section 4.2) and recomputes every binding field, so it does not trust the relayed value.
- **Migration:** a database created before Phase 3 is rebuilt once on startup, keeping all rows.

## 10. Still disabled

- `restart_service` remains denied at Policy (`tool_not_enabled`) and stubbed at the Tool Backend (`tool_disabled`) until this contract is approved, the sensitive-action Policy extension is approved, and the Audit contract with durable ACK is implemented.
- No approval record is produced by any test that reaches the backend. Tests for this contract use a denied or fake backend.

## 11. Open questions for Owner A

1. Approval lifetime: 10 minutes proposed. Confirm or change.
2. Who holds the consumption store: `approval_interface` (proposed, Owner B) or the Audit Service (Owner A)? This draft gives it to `approval_interface`.
3. Is `approver_role` needed beyond `oncall_engineer` for the MVP? Proposed: no.
4. Audit ACK semantics for consumption: confirm they match the Wave 2 Audit contract once drafted.
