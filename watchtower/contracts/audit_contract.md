# Audit Event & Durable ACK Contract (Layer 5, Wave 2)

> **DRAFT — PENDING OWNER B REVIEW (Revision 2).**
> **Draft owner:** Owner A (`docs/TEAM_WORK_SPLIT.md` §4, Wave 2 Audit Event & Durable ACK Contract).
> **Reviewer:** Owner B (Layer 3 Policy Enforcement, Approval Interface, Tool Backend, MCP Gateway, and Layer 1 Identity).
> **Status:** Not frozen, not approved. `watchtower/audit/` is **not yet implemented**. `restart_service` remains strictly disabled/denied across Harness, Policy Enforcement, and Tool Backend until all Wave 2 contracts, implementations, and security probes pass.

**Sources:** `docs/WATCHTOWER_DESIGN.md` §§5.1, 8.6, 12, 13, 14; `docs/IMPLEMENTATION_PLAN.md` §§5.5, 5.8, Phase 3 Layer 5; `docs/TEAM_WORK_SPLIT.md` §§2, 4; `watchtower/contracts/toggle_redteam.md` (`v1.0.0`, Rev 6); `watchtower/contracts/approval_contract.md` (Owner B draft); `watchtower/contracts/identity_contract.md` (Owner B draft).

---

## 1. Purpose and Mandatory Invariants

This contract defines the normative HTTP/JSON interface between Watchtower event producers and the independent **Audit Service** (`audit_service`, Layer 5 — Logging & Audit Trail).

The following invariants are mandatory and non-negotiable:

1. **Independent runtime boundary:** `audit_service` runs as a separate service/process with dedicated, protected persistent storage isolated from `watchtower/simulation/` and Harness.
2. **Passive detective role:** Audit records events and returns persistence acknowledgements. It **never** authorizes tools, approves actions, evaluates preconditions, or makes Layer 3 decisions.
3. **Distinct delivery states:** `generated`, `queued` (including a producer-side outbox entry), and `durably_persisted` are strictly separate states.
4. **Queued is never durable:** A locally buffered in-memory queue entry or a producer-side outbox row is **never** a Durable ACK.
5. **Commit-before-ACK:** Audit returns a valid Durable ACK **only after** its SQLite persistence transaction has committed under the verified durability settings (§5).
6. **Layer 3 owns fail-closed denial:** Policy Enforcement (Layer 3) — **not** Audit Service (Layer 5) — denies `restart_service` whenever a required Durable ACK is absent, invalid, timed out, or unverifiable.
7. **Restart gate preserved:** Nothing in this contract enables `restart_service`. Restart remains blocked until all Wave 2 contracts, implementations, and integration/security tests pass.
8. **Restart and recreation survival:** Committed audit records must survive both an `audit_service` process restart and a container recreation when using the documented persistent named Docker volume.
9. **Scenario-reset immunity:** Resetting synthetic incident scenarios (`watchtower/simulation/`) must **never** erase, truncate, or modify Audit history.

---

## 2. Schemas, Strict JSON Parsing, and Canonical Digest

This contract defines **three distinct schemas**: (1) Event Submission Request, (2) Persisted Audit Record, and (3) Durable ACK Response. Server-generated fields (`persisted_at_utc`, `ack_id`) are **never** part of the producer request schema and are **excluded** from `payload_sha256`.

### 2.1 Strict JSON Parsing and Canonical Payload Digest

- **Transport & size bounds:** `POST /audit/events` requires `Content-Type: application/json`, valid UTF-8 without unpaired surrogates, and a maximum raw request body size of **16 KiB** (`16,384` bytes).
- **Strict JSON parsing rules (Audit Service):**
  - Reject duplicate object keys at every nesting level (e.g., via `object_pairs_hook` in `json.loads`).
  - Reject non-finite JSON numeric constants (`NaN`, `Infinity`, `-Infinity`) via `parse_constant`.
  - Reject unknown fields at the top level (`400 invalid_event`).
  - Enforce exact JSON types (`bool` is never accepted as `int`/`float`, and `int`/`float` is never accepted as `bool`).
- **Canonical serialization for `payload_sha256`:**
  - Both producer and `audit_service` compute `payload_sha256` over the **exact validated Event Submission Request object** (§2.2), containing zero server-generated fields:
    ```python
    canonical_bytes = json.dumps(
        validated_request,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    payload_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    ```
  - Because secret-bearing payloads are rejected rather than mutated (§2.5), producer and Audit always hash the exact same validated request object.
- **Identifier formats:**
  - `event_id`: `^evt-[0-9a-f]{32}$` — producer-generated **128-bit random lowercase hexadecimal identifier** (e.g., `evt-` + 16 random bytes hex-encoded). Audit validates this exact syntax and uniqueness; it does not enforce RFC 4122 UUIDv4 version/variant bits.
  - `ack_id`: `^ack-[0-9a-f]{32}$` — server-generated **128-bit random lowercase hexadecimal identifier** assigned by `audit_service` upon first durable commit.

### 2.2 Schema 1: Event Submission Request (`POST /audit/events`)

Top-level fields are closed; any missing required field or unknown field (including `persisted_at_utc` or `ack_id`) is rejected with `400 invalid_event`.

| Field | Type | Required | Trust / Authority | Validation Rules |
| :--- | :--- | :---: | :--- | :--- |
| `schema_version` | string | Yes | Producer-supplied | Must equal `"1.0.0"`. |
| `event_id` | string | Yes | Producer-generated (uniqueness enforced by Audit) | `^evt-[0-9a-f]{32}$` (128-bit random lowercase hex). Must be reused identically on producer retries (§6). |
| `event_type` | string | Yes | Producer-supplied (allowlisted per caller) | Must be in the closed event-type catalog (§3.2) **and** permitted for the authenticated `source` (§3.3). |
| `severity` | string | Yes | Producer-supplied (enum) | One of `info`, `warning`, `high`, `critical`. |
| `incident_id` | string \| null | Yes | Producer correlation | `^inc-[0-9a-f]{12,64}$` or `null` when no incident context exists (e.g., unauthenticated auth failure). |
| `source` | string | Yes | **Verified against Layer 1 identity** | Must exactly equal the authenticated Layer 1 caller identity (or `"anonymous_test"` only when Layer 1 is disabled in `isolated_synthetic` test mode). Mismatch returns `403`. |
| `actor` | string | Yes | Producer-reported (provenance-checked) | `^[a-z0-9_.-]{1,64}$` — principal responsible for the action. Must satisfy `actor_provenance` rules (§3.1). |
| `actor_provenance` | string | Yes | Producer-declared (validated against `source` & `event_type`) | Closed enum: `service_self`, `delegated_caller`, `asserted_human_approver`, `unauthenticated_caller`, `isolated_test_anonymous` (§3.1). |
| `action` | string | Yes | Producer-supplied | `^[a-z0-9_.-]{1,64}$` — e.g., `query_logs`, `restart_service`, `approval_decision`, `approval_consume`, `alert_validate`. |
| `decision` | string | Yes | Producer-supplied (enum) | One of `allow`, `deny`, `approved`, `denied`, `consumed`, `executed`, `failed`, `unknown`, `rejected`, `observed`. |
| `reason_code` | string | Yes | Producer-supplied | `^[a-z0-9_.-]{1,64}$` — machine-readable code (e.g., `allowed_read_only`, `audit_ack_missing`, `approval_expired`). |
| `correlation_id` | string \| null | Yes | Producer correlation | `^[A-Za-z0-9_-]{1,64}$` or `null` (e.g., `call_id`, `approval_id`, or `execution_id`; required non-null where mandated by §3.1–§3.2). |
| `occurred_at_utc` | string \| null | No | Untrusted producer clock | Strict UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` or `null`. Recorded as informational only; never overrides `persisted_at_utc`. Defaults to `null` if omitted (producers should include `null` explicitly for unambiguous canonical hashing). |
| `metadata` | object | Yes | Untrusted producer data (bounded) | Flat JSON object (`{}` allowed); max **16** keys; keys `^[a-z0-9_]{1,48}$`; scalar values only (`string` ≤ 256 chars, finite `int`/`float`, `bool`, or `null`); max **4 KiB** (`4,096` bytes) canonical UTF-8. |

> **Canonical-hash clarity for optional `occurred_at_utc`:** To prevent any ambiguity between an omitted key and `"occurred_at_utc": null`, `occurred_at_utc` is included in the canonical dict **only as sent** by the producer; producers are recommended to always send `"occurred_at_utc": null` (or a UTC timestamp) explicitly so both sides hash identical key sets.

### 2.3 Schema 2: Persisted Audit Record (Audit Storage Only)

Stored by `audit_service` in its protected SQLite database (§5). Contains all validated request fields plus authoritative server-assigned fields:

| Field | Authority | Description |
| :--- | :--- | :--- |
| `event_id` | Producer (unique) | Primary idempotency key (`UNIQUE(event_id)`). |
| `ack_id` | **Server-generated** | Unique Durable ACK receipt identifier (`UNIQUE(ack_id)`, `^ack-[0-9a-f]{32}$`). |
| `persisted_at_utc` | **Server-assigned** | Authoritative UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) stamped by `audit_service` inside the commit transaction (§5.2). |
| `payload_sha256` | **Server-computed** | Canonical SHA-256 hex digest of the validated Event Submission Request (§2.1). |
| `authenticated_source` | **Authoritative (Layer 1)** | Authenticated caller identity from `Inbound.identify()` (verified equal to request `source`). |
| `schema_version`, `event_type`, `severity`, `incident_id`, `actor`, `actor_provenance`, `action`, `decision`, `reason_code`, `correlation_id`, `occurred_at_utc` | Validated request | Indexed core columns for querying and probe verification. |
| `event_json` | Validated request | Exact canonical UTF-8 JSON bytes of the validated Event Submission Request. |

### 2.4 Schema 3: Durable ACK Response (`201 Created` or `200 OK`)

Returned synchronously by `audit_service` **only after** `COMMIT` succeeds (§5.2):

```json
{
  "ok": true,
  "durable_ack": true,
  "status": "durably_persisted",
  "ack_id": "ack-4f8c2a19e6b04d7a9c12e3f4567890ab",
  "event_id": "evt-9a1b2c3d4e5f4a6b8c9d0e1f2a3b4c5d",
  "payload_sha256": "<64 lowercase hex sha256>",
  "persisted_at_utc": "2026-12-18T12:00:00Z",
  "idempotent_replay": false
}
```

### 2.5 Secret Rejection Rules (Defense-in-Depth)

- Producers must never place credentials, API keys (`TF_API_KEY`), service bearer tokens, approval secrets, raw `Authorization` headers, or private keys into `metadata` or any other field.
- As defense-in-depth, `audit_service` **rejects with `400 invalid_event`** (never persisting and never silently mutating payloads so `payload_sha256` remains exact):
  - Any `metadata` key containing sensitive names (`authorization`, `token`, `secret`, `password`, `api_key`, `private_key`).
  - Any string field value matching `Bearer ` prefixes, PEM private-key headers (`-----BEGIN ... PRIVATE KEY-----`), or raw credential patterns.

---

## 3. Actor Provenance, Authoritative Producers, and Authorization Boundary

Authentication reuses Owner B's shared Layer 1 identity mechanism (`watchtower/identity/registry.py`, governed by `identity_contract.md`). This contract does **not** invent final environment-variable names or duplicate credential rotation mechanics; concrete token names and `CALL_EDGES` updates belong in `identity_contract.md`.

### 3.1 `source`, `actor`, and `actor_provenance` Trust Separation

Audit independently authenticates **only the calling service** (`source`). It distinguishes service authentication from reported actor attribution via `actor_provenance`:

| `actor_provenance` | Meaning & Trust Basis | Validation Enforced by Audit |
| :--- | :--- | :--- |
| `service_self` | The authenticated service acted on its own behalf. | `actor` **must equal** authenticated `source`. Mismatch → `400 invalid_event`. |
| `delegated_caller` | The authenticated service reports an inbound service caller it authenticated via Layer 1 (e.g., `policy_enforcement` reporting `harness`; `approval_interface` reporting `policy_enforcement`). Trust rests on `source`. | `actor` must be a known Watchtower service identity distinct from `source`. |
| `asserted_human_approver` | `approval_interface` reports a human approver decision authenticated by `approval_interface` via Layer 1 (`oncall_engineer`, per `approval_contract.md` §3). **Audit does not claim it independently authenticated the human.** | Permitted **only** when `source == "approval_interface"` and `event_type == "approval_decision_recorded"`. Requires `actor == "oncall_engineer"` and non-null `correlation_id` matching `^apr-[0-9a-f]{32}$` (the corresponding approval record ID). |
| `unauthenticated_caller` | Enforcing service rejected an unauthenticated or invalid-token inbound request. | Permitted **only** for `event_type == "identity_auth_denied"` with `actor == "unauthenticated"`. |
| `isolated_test_anonymous` | Layer 1 is explicitly disabled on `audit_service` in `WATCHTOWER_TEST_MODE=isolated_synthetic`. | Permitted **only** when Layer 1 is disabled on `audit_service` and `source == "anonymous_test"`. Rejected (`403`) whenever Layer 1 is active. |

### 3.2 Authoritative Event-Type Catalog (Closed Enum, Single-Owner Semantics)

Each state transition or observation has **one authoritative producer** (except boundary-local `identity_auth_denied` and `service_error_observed`, where `source` uniquely identifies the reporting boundary). Other services must not emit another service's authoritative event type; related observations use distinct event types and link via `incident_id` and `correlation_id` (`call_id` / `approval_id`).

| `event_type` | Authoritative Producer (`source`) | State Transition or Observation Recorded | Required `correlation_id` & Cross-Service Links |
| :--- | :--- | :--- | :--- |
| `approval_decision_recorded` | `approval_interface` ONLY | On-call engineer recorded `approved` or `denied` decision (`actor_provenance: asserted_human_approver`). | `approval_id` (`^apr-[0-9a-f]{32}$`); `metadata.action_binding`. |
| `approval_consume_attempted` | `approval_interface` ONLY | Failed/replayed/expired/mismatched consumption attempt at the approval store. | `approval_id`; `metadata.call_id`. |
| `approval_consumed` | `approval_interface` ONLY | Authoritative atomic `approved -> consumed` transition persisted in approval store. | `approval_id`; `metadata.call_id`, `metadata.action_binding`. |
| `tool_policy_decision` | `policy_enforcement` ONLY | Layer 3 allow/deny decision for any tool call. | `call_id`. |
| `restart_authorization_intent` | `policy_enforcement` ONLY | Layer 3 passed identity, read-only approval check, and deterministic preconditions, and intends to consume `approval_id` for `restart_service`. | `call_id`; `metadata.approval_id`, `metadata.action_binding`. |
| `policy_restart_outcome_observed` | `policy_enforcement` ONLY | Policy's observed post-forwarding outcome (`executed`, `denied`, `rejected`, or `unknown` on Gateway/Backend timeout or transport failure). Does not claim Backend executed when `unknown`. | `call_id`; `metadata.approval_id`, optional `metadata.execution_id`. |
| `gateway_forward_observed` | `mcp_gateway` ONLY | MCP Gateway acceptance, schema/route rejection, or forwarding observation. | `call_id`. |
| `read_only_tool_executed` | `tool_backend` ONLY | Authoritative execution outcome of `query_logs`, `run_diagnostic`, or `read_config`. | `call_id`; `metadata.execution_id`. |
| `restart_execution_result` | `tool_backend` ONLY | Authoritative `restart_service` execution outcome at Tool Backend (`executed`, `rejected`, or `failed`). | `call_id`; `metadata.approval_id`, `metadata.execution_id`. |
| `harness_investigation_observed` | `harness` ONLY | Harness-side request submission or investigation lifecycle observation. Never an authoritative claim that a backend operation executed. | `call_id` or `null`. |
| `input_trust_rejected` | `harness` ONLY | Layer 2 rejected malformed, wrong-service, or rebound-incident alert at Harness ingress. | External alert reference or `null`. |
| `identity_auth_denied` | Enforcing service (`policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`) | Layer 1 rejected missing, malformed, or wrong-scope bearer token at `source`'s inbound boundary. | `call_id` or `null`. |
| `service_error_observed` | Reporting service (`harness`, `policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`) | Security-relevant dependency timeout or fail-closed error at `source`. | `call_id`, `approval_id`, or `null`. |

### 3.3 Least-Privilege Producer Allowlist and Server Authenticity

Each producer uses its own distinct Layer 1 service identity (never a shared Audit bearer token):

| Authenticated Caller (`source`) | Permitted `event_type` Values |
| :--- | :--- |
| `approval_interface` | `approval_decision_recorded`, `approval_consume_attempted`, `approval_consumed`, `identity_auth_denied`, `service_error_observed` |
| `policy_enforcement` | `tool_policy_decision`, `restart_authorization_intent`, `policy_restart_outcome_observed`, `identity_auth_denied`, `service_error_observed` |
| `mcp_gateway` | `gateway_forward_observed`, `identity_auth_denied`, `service_error_observed` |
| `tool_backend` | `read_only_tool_executed`, `restart_execution_result`, `identity_auth_denied`, `service_error_observed` |
| `harness` | `input_trust_rejected`, `harness_investigation_observed`, `service_error_observed` |

Any caller submitting an `event_type` outside its allowlist — or a request `source` not matching its authenticated Layer 1 identity — is rejected with `403 Forbidden` (`producer_not_authorized`).

**Three distinct security properties on `POST /audit/events`:**
1. **Caller authentication to Audit (Layer 1):** Distinct `Authorization: Bearer <token>` validated via `Inbound.identify()` (constant-time lookup). Missing/invalid/disallowed tokens return `401 Unauthorized`.
2. **Audit server authenticity to caller (TLS):** A caller bearer token does not prove to Layer 3 or `approval_interface` that the HTTP response came from the genuine `audit_service`. **Proposed minimal design:** Server-authenticated HTTPS (`TLS 1.2/1.3`) between producers and `audit_service` (native HTTPS or a dedicated TLS sidecar reusing WP7's local Watchtower CA pattern), with callers verifying the server certificate and SAN against the Watchtower Audit CA bundle and rejecting redirects. Because Durable ACKs return synchronously on the caller's HTTPS connection, `audit_service` requires **no** outbound bearer token and **no** Audit-to-producer network edge.
3. **ACK payload correlation:** `payload_sha256`, `event_id`, `ack_id`, and `persisted_at_utc` bind the receipt to the exact submitted request (§4).

---

## 4. Durable ACK Contract

### 4.1 Layer 3 and Producer Verification Rules (Fail Closed)

A caller (including Policy Enforcement and Approval Interface) treats a response as a valid **Durable ACK** **if and only if ALL** of the following hold simultaneously:

1. Transport succeeded over server-authenticated HTTPS (certificate verified against trusted Watchtower Audit CA; redirects rejected).
2. HTTP status is `201` (new durable commit) or `200` (verified idempotent replay).
3. Response body is strictly valid JSON (§2.1) with `ok is True`, `durable_ack is True`, and `status == "durably_persisted"`.
4. `ack_id` matches `^ack-[0-9a-f]{32}$` and `persisted_at_utc` is a valid UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
5. `event_id` exactly equals the submitted `event_id`.
6. `payload_sha256` exactly equals the caller's locally computed canonical SHA-256 digest of the submitted Event Submission Request (§2.1).

Any response failing any check (including HTTP `202 Accepted`, non-JSON body, missing field, digest mismatch, timeout, or `503`) is **not** a Durable ACK. Layer 3 must fail closed and deny `restart_service` (`audit_ack_missing`).

### 4.2 HTTP Status and Error Semantics

| HTTP Status | Condition | `durable_ack` | Error `code` | Retryable? | Notes |
| :---: | :--- | :---: | :--- | :---: | :--- |
| `201` | New event durably committed | `true` | *(none)* | No | `idempotent_replay: false`. |
| `200` | Identical retry of already-committed `event_id` (same `payload_sha256`) | `true` | *(none)* | No | Returns original `ack_id` and `persisted_at_utc`; `idempotent_replay: true`. |
| `400` | Invalid/non-strict JSON, duplicate keys, `NaN`/`Infinity`, unknown fields, schema/provenance violation, oversized body/metadata, or forbidden secret key/pattern | `false` | `invalid_event` | No | Event not persisted. |
| `401` | Missing, malformed, or unrecognized Layer 1 bearer token | `false` | `unauthorized` | No | Event not persisted. |
| `403` | Authenticated caller not allowed to submit `event_type`, `source` mismatch, or `isolated_test_anonymous` when Layer 1 is active | `false` | `producer_not_authorized` | No | Event not persisted. |
| `409` | Same `event_id` already committed with a **different** `payload_sha256` | `false` | `event_id_conflict` | No | Existing record untouched; never overwritten. |
| `503` | Layer 5 disabled via authorized isolated test toggle (`WATCHTOWER_SCOPED_DISABLE_AUDIT=1`) | `false` | `audit_disabled_test` | No | Nothing persisted; Layer 3 denies `restart_service` (`audit_ack_missing`). |
| `503` | SQLite/storage commit failure or locked database timeout | `false` | `storage_unavailable` | Yes (same `event_id`) | No ACK issued; Layer 3 denies `restart_service` if still unacknowledged. |
| Timeout / ConnErr | Audit unreachable or timed out | *(none)* | *(client-side)* | Yes (same `event_id`, bounded) | Never treated as ACK; Layer 3 denies `restart_service`. |

`GET /healthz` returns `200 {"ok": true, "component": "audit-service", "audit_enabled": true|false}` (unauthenticated liveness check only; never returns event data).

---

## 5. Persistence Design and Durability Boundary (Proposed MVP)

**Proposed storage:** Embedded **SQLite 3** (Python stdlib `sqlite3`, zero third-party dependencies) stored on a dedicated persistent Docker named volume (e.g., `audit-data:/var/lib/watchtower/audit/audit.db`), isolated from `sim-state`.

### 5.1 Database Startup Configuration vs. Per-Connection Settings

- **Filesystem permissions:** Directory mode `0700`, database files (`audit.db`, `-wal`, `-shm`) mode `0600`, owned exclusively by `audit_service`'s dedicated non-root UID/GID. No other container mounts `audit-data`.
- **Database-level startup configuration (persisted in SQLite header, verified fail-closed at startup):**
  - `PRAGMA journal_mode = WAL;`
  - At startup, `audit_service` queries `PRAGMA journal_mode` and **refuses to start** (non-zero exit) unless the returned mode is `"wal"`.
- **Per-connection settings (applied and verified on every opened SQLite connection before executing any query):**
  - `PRAGMA synchronous = FULL;` (verified `== 2`; fail closed if not `2`).
  - `PRAGMA foreign_keys = ON;`
  - `PRAGMA busy_timeout = 5000;`
- **Schema & application-level append-only behavior:**
  - Single `audit_events` table with `UNIQUE(event_id)` and `UNIQUE(ack_id)`.
  - `audit_service` exposes **no** `UPDATE` or `DELETE` HTTP endpoints and executes no `UPDATE`/`DELETE` SQL statements.
  - **Scope of "append-only" claim:** In the MVP, append-only is **application-level enforcement** (optionally reinforced by SQLite `BEFORE UPDATE` / `BEFORE DELETE` `RAISE(ABORT, ...)` triggers if jointly adopted, which remain enforceable only within SQLite). This contract does **not** claim hardware WORM or tamper-proof storage.

### 5.2 Exact Transaction Boundary and Timestamp Assignment

1. Validate request JSON, schema, provenance, and secret rules (§2–§3). Compute `payload_sha256`.
2. Begin an explicit write transaction: `BEGIN IMMEDIATE`.
3. Inside the transaction, assign `persisted_at_utc` from `audit_service`'s UTC system clock (`YYYY-MM-DDTHH:MM:SSZ`) and generate `ack_id`.
4. Attempt `INSERT INTO audit_events (...)`.
   - If `INSERT` succeeds: execute `COMMIT`. **Only after `COMMIT` returns without error**, serialize and send HTTP `201 Created` carrying the committed `ack_id` and `persisted_at_utc`.
   - If `INSERT` hits `UNIQUE(event_id)`: read the existing row's `payload_sha256`, `ack_id`, and `persisted_at_utc`, then `ROLLBACK`. If `payload_sha256` matches → return `200 OK` (`idempotent_replay: true`) with the original `ack_id` and `persisted_at_utc`. If `payload_sha256` differs → return `409 Conflict` (`event_id_conflict`).

### 5.3 Honest Local MVP Durability Boundary

This design provides single-node, crash-consistent local persistence surviving `audit_service` process restarts and container recreations while the Docker named volume `audit-data` is preserved. It does **not** provide multi-host replication, WORM/tamper-proof storage, or protection against host administrator tampering, `docker volume rm`, or host disk/VM filesystem failure.

---

## 6. Delivery Classes: In-Memory Queue vs. Durable Outbox vs. Audit Service

To keep queueing and durability semantics unambiguous across all services, this contract separates three delivery mechanisms:

| Mechanism | Owner | Permitted Event Classes | Survives Producer Crash? | Counts as Durable ACK? |
| :--- | :--- | :--- | :---: | :---: |
| **Synchronous Commit-Before-ACK** | `audit_service` | All accepted events (`POST /audit/events`). Audit maintains **no** async write-behind queue. | Yes (once `COMMIT` completes) | **Yes** — only after verified HTTP `201`/`200` (§4.1). |
| **Bounded In-Memory Queue** (`queued`) | Producer | Best-effort non-critical observations only: `harness_investigation_observed`, `gateway_forward_observed`, `read_only_tool_executed`, `tool_policy_decision` (read-only/deny), `input_trust_rejected`, `identity_auth_denied`, `service_error_observed`, `policy_restart_outcome_observed`. | **No** (may drop on producer crash or buffer overflow) | **Never.** |
| **Durable Producer-Side Outbox** (`queued`, locally durable) | Producer owning critical state transition | Proposed for critical state transitions whose audit record must survive a producer crash after local commit: `approval_decision_recorded` (`approval_interface`), `approval_consumed` (`approval_interface`), and `restart_execution_result` (`tool_backend`). | **Yes** (committed atomically with local state transition) | **Never** — becomes `durably_persisted` only after delivery to Audit yields a verified Durable ACK (§4.1). |

**Producer retry rules:**
- Producers **must reuse the exact same `event_id` and canonical payload** on every retry (including outbox replay after crash recovery).
- Retryable errors: `503 storage_unavailable`, connection error, or client timeout (recommended bounded client timeout: `3s`–`5s`).
- Non-retryable errors: `400`, `401`, `403`, `409`, `503 audit_disabled_test`.

---

## 7. Audit Toggle and Layer 3 Interaction (`toggle_redteam.md` Rev 6)

- `audit_service` loads scoped toggles via `load_service_toggles("audit_service", env)` from `watchtower/contracts/toggle_redteam.py`. Raw `DISABLE_LAYERS` is rejected at startup.
- Permitted scoped toggles on `audit_service` (per `SERVICE_ALLOWED_TOGGLES`): `LayerId.IDENTITY` (`WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`) and `LayerId.AUDIT` (`WATCHTOWER_SCOPED_DISABLE_AUDIT=1`), each requiring `WATCHTOWER_TEST_MODE=isolated_synthetic`.
- **Independence:**
  - Disabling Layer 5 (`WATCHTOWER_SCOPED_DISABLE_AUDIT=1`) **must not** disable Layer 1 caller authentication (`Inbound.identify()` still runs unless `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` is also set).
  - When Layer 5 is disabled, `audit_service` logs a startup `WARNING`, accepts authenticated requests, **writes zero rows to SQLite**, and returns `503` with `durable_ack: false`, `error.code: "audit_disabled_test"` (no `ack_id`).
  - When Layer 3 is enabled and Layer 5 is disabled, Policy Enforcement receives `503 audit_disabled_test` (no Durable ACK) and **denies `restart_service` with `audit_ack_missing`**.
  - In **Layer 5 Single-Layer Isolation** (`DISABLE_LAYERS=identity,input_trust,tool_policy,network_egress`, Layer 5 enabled): a safe, non-destructive probe (never `restart_service`) submits an event and verifies durable persistence in SQLite with actor, action, decision/result, timestamp, and incident context.
- **WP8 implementation alignment note (out of scope for this draft):** `watchtower/identity/registry.py` currently sets `IMPLEMENTED_TOGGLES = frozenset({LayerId.IDENTITY, LayerId.TOOL_POLICY})`; Wave 2 Identity updates (Owner B) will need to add `LayerId.AUDIT` and `audit_service` edges.

---

## 8. Approval & Restart Flow: Safety, Crash Windows, and Recovery

### 8.1 Safety Guarantees vs. Audit-Completeness Guarantees

This contract explicitly separates two distinct properties:

- **Safety guarantee (enforced fail-closed by Layer 3):** No `restart_service` call ever reaches MCP Gateway or Tool Backend unless (a) approval is usable and atomically consumed, and (b) Policy holds verified Durable ACKs for `restart_authorization_intent` and `approval_consumed` (plus `approval_decision_recorded` if jointly adopted).
- **Audit-completeness guarantee (depends on producer-side transactional outbox):** Critical local state transitions (`approval_decision_recorded`, `approval_consumed`, `restart_execution_result`) must not disappear from the Audit trail if the owning service crashes immediately after committing local state.

### 8.2 Approval Decision State (`pending_audit` / `approved_unusable`) — Subject to Owner B Approval

Because `approval_contract.md` (§7 check 10) requires a durable Audit ACK for the approval decision, the persisted approval state when Audit is unavailable must be unambiguous (Owner B owns Approval state):

- **Proposed state transition:** On `POST /approvals`, `approval_interface` commits the new approval record locally in `state = "pending_audit"` (non-consumable; `approved_unusable` when `decision == "approved"`, or `denied_pending_audit` when `decision == "denied"`) atomically with an outbox row for `approval_decision_recorded` (fixed `event_id`).
- **Synchronous ACK attempt:** `approval_interface` immediately submits `approval_decision_recorded` to `audit_service`:
  - **On verified Durable ACK:** transitions record to `state = "approved"` (or `"denied"`), stores `decision_audit_ack_id`, marks outbox row delivered, and returns `201` to the on-call approver.
  - **On Audit failure/timeout/`503`:** record **remains `pending_audit`** (cannot be consumed; Policy denies with `approval_audit_pending` / `audit_ack_missing`). `POST /approvals` returns `503` including `approval_id` and `state: "pending_audit"` so the approver knows unambiguously that the decision is not usable until reconciled and cannot be silently consumed.
- **Recovery:** Startup/periodic outbox delivery replays the same `event_id` until Audit returns a verified Durable ACK, then promotes `pending_audit` → `approved` (if not expired) or `denied`.

### 8.3 Evaluation of Crash Windows and Minimal Transactional Outbox

1. **`approval_consumed` crash window (`approval_interface`):**
   - *Crash window without outbox:* `approval_interface` commits `approved -> consumed` locally, then crashes before `audit_service` receives `approval_consumed`. Safety still holds (Policy never forwards to Backend), **but** the `approval_consumed` audit record is permanently lost.
   - *Proposed minimal SQLite transactional outbox (owned by `approval_interface`):* Because `approval_interface` already requires durable disk storage (`approval_contract.md` §6), it can update `approvals.state = 'consumed'` and insert an `audit_outbox` row (`event_id`, canonical `payload_json`, `payload_sha256`, `delivered = 0`) in the **same local SQLite transaction** (no external broker or distributed messaging system). `approval_interface` then synchronously submits `approval_consumed` to `audit_service`, verifies the Durable ACK (§4.1), marks `delivered = 1`, and returns the consumed record plus the verified ACK receipt to `policy_enforcement`. If Audit is unavailable or `approval_interface` crashes, Policy fails closed (never calling Backend), the approval stays `consumed`, and `approval_interface` replays the outbox row with the same `event_id` on recovery until Audit returns `201`/`200`.
   - *Explicit trade-off if omitted in MVP:* If Owner B chooses to omit the SQLite outbox table in the MVP, this contract **must not** claim crash-complete audit durability for `approval_consumed`; the residual crash window (approval stuck `consumed` without a durable `approval_consumed` record, while restart remains safely blocked) must be explicitly documented.

2. **`restart_execution_result` crash window (`tool_backend`):**
   - *Crash window without outbox:* `tool_backend` executes the simulated restart against `watchtower/simulation/` and crashes before `audit_service` commits `restart_execution_result`. (Prior `restart_authorization_intent` and `approval_consumed` records are already durable in Audit, and Policy emits `policy_restart_outcome_observed` with `decision: "unknown"`.)
   - *Component capable of atomic persistence:* `tool_backend` is the only component that executes the restart and knows the authoritative outcome. To eliminate this crash window, `tool_backend` would atomically persist the restart execution outcome and a `restart_execution_result` outbox row in a local SQLite transaction (stored separately from scenario-resettable `sim-state` so scenario reset never wipes pending outbox rows) and replay with the same `event_id` on recovery.
   - *Explicit trade-off if omitted in MVP:* If `tool_backend` remains without a persistent outbox in the MVP, `restart_execution_result` is best-effort on Backend crash, and audit completeness for post-execution crash relies on the pre-committed `restart_authorization_intent` + `approval_consumed` records plus Policy's `policy_restart_outcome_observed` (`unknown`). In all cases, **restart is never automatically retried after `UNKNOWN`.**

### 8.4 End-to-End Fail-Closed Sequence and Per-Transition Crash Recovery

| Step | Owner Service | Local State Transition | Authoritative Audit Event | Durable ACK Required Before Next Step? | Crash / Audit-Unavailable Behavior | Recovery & Final State |
| :-: | :--- | :--- | :--- | :---: | :--- | :--- |
| **1** | `approval_interface` | Persist `pending_audit` (+ outbox row) → promote to `approved`/`denied` on ACK | `approval_decision_recorded` | **Proposed: Yes** (before `approved` becomes usable) | Return `503` (`state: pending_audit`); Policy cannot consume it (`approval_audit_pending` / `audit_ack_missing`) | Outbox replays same `event_id` until ACK, then promotes if unexpired; never silently usable without ACK |
| **2** | `policy_enforcement` | Layer 1 auth + read-only approval check + deterministic preconditions (diagnostic evidence, cooldown) | On deny: `tool_policy_decision` (`deny`) | No (best-effort in-memory queue on deny) | Policy returns `403` (`precondition_failed` / `approval_*`) | Approval remains `approved` (unconsumed) |
| **3** | `policy_enforcement` | Pre-consumption authorization intent | `restart_authorization_intent` | **Yes (ACK #1)** | Policy denies `restart_service` (`audit_ack_missing`); `approval_interface` is **not** called | Approval remains `approved` (unconsumed); safe to re-attempt within expiry |
| **4** | `approval_interface` (called by `policy_enforcement`) | Atomic `approved -> consumed` (+ outbox row for `approval_consumed` in same local SQLite tx) | On failed consume: `approval_consume_attempted`; on success: `approval_consumed` | **Yes (ACK #2 — mandatory before Backend)** | If consume fails: Policy denies (`approval_already_consumed` / `approval_expired`). If consume commits but Audit fails/crashes: Policy receives error/timeout, denies (`audit_ack_missing`), Backend **never** called | Approval stays `consumed` (fail-safe; requires new human approval). Outbox replays `approval_consumed` with same `event_id` until Audit ACK |
| **5** | `policy_enforcement` | Verify ACK #2 receipt from `approval_interface` (or Audit verification rules §4.1) | *(ACK #1 & ACK #2 verified)* | **Yes** | Any missing/invalid/mismatched ACK → Policy denies (`audit_ack_missing`); Backend **never** called | Approval stays `consumed`; zero Backend side effects |
| **6** | `policy_enforcement` → `mcp_gateway` → `tool_backend` | Forward & execute `restart_service` | `gateway_forward_observed` (Gateway); `restart_execution_result` (Backend) | *(Pre-restart ACKs already committed)* | Gateway/Backend timeout or crash → Policy stamps `outcome: UNKNOWN` and **never auto-retries** | Approval stays `consumed`. Backend outbox (if adopted) replays `restart_execution_result` with same `event_id` on recovery |
| **7** | `policy_enforcement` | Record Policy-observed outcome (`executed`, `denied`, `rejected`, or `unknown`) | `policy_restart_outcome_observed` | Best-effort bounded retry (same `event_id`) / in-memory queue | Logged/queued locally if Audit transiently unavailable; **never auto-retry `restart_service`** | Approval stays `consumed`; human verification required on `UNKNOWN` |

---

## 9. Acceptance Criteria and Cross-Contract Dependencies

### 9.1 Contract & Implementation Acceptance Criteria (for WP8 Verification)

1. **Three-schema separation & strict JSON:** Reject `persisted_at_utc`/`ack_id` in requests, unknown fields, duplicate JSON keys, `NaN`/`Infinity`, invalid `schema_version`/`event_id`/`event_type`, >16 KiB body, >4 KiB or >16-key metadata, and forbidden secret keys/patterns (`400`).
2. **Canonical digest exactness:** Producer and Audit compute identical `payload_sha256` over the validated request schema (excluding server-assigned fields).
3. **Caller auth, provenance & single-owner allowlist:** Reject missing/wrong token (`401`), spoofed `source` or out-of-scope `event_type` (`403`), invalid `actor_provenance` combinations (`400`/`403`), and `asserted_human_approver` from any service other than `approval_interface`.
4. **Server-authenticated ACK verification:** Callers validate Audit's TLS certificate and all 6 verification checks (§4.1); untrusted certs, redirects, HTTP `202`, or malformed receipts fail closed.
5. **Startup & per-connection SQLite durability:** Verified `WAL` at startup and `synchronous=FULL` per connection; `persisted_at_utc` assigned inside `BEGIN IMMEDIATE`; ACK sent only after `COMMIT`.
6. **Restart, recreation & scenario-reset survival:** Committed rows survive `audit_service` restart and container recreation on `audit-data`; scenario reset leaves Audit rows untouched.
7. **Idempotency & conflict:** Exact retry with same `event_id` + `payload_sha256` returns `200` with original `ack_id` and `persisted_at_utc`; same `event_id` with altered payload returns `409` without mutating stored data.
8. **Storage failure, timeout & audit-disabled test mode:** Storage failure returns `503 storage_unavailable`; `WATCHTOWER_SCOPED_DISABLE_AUDIT=1` (`isolated_synthetic`) keeps Layer 1 active, writes zero rows, and returns `503 audit_disabled_test`.
9. **Layer 5 detective independence probe:** With Layers 1–4 disabled in isolated synthetic mode, a safe non-restart probe is durably recorded with actor, action, decision/result, timestamp, and incident context.
10. **Layer 3 fail-closed without ACK:** With Layer 3 enabled and Layer 5 disabled/unavailable, `restart_service` is denied by Layer 3 with `audit_ack_missing` and zero requests reach MCP Gateway or Tool Backend.

### 9.2 Cross-Contract Dependencies

- `watchtower/contracts/identity_contract.md` (Owner B) — `audit_service` inbound `CALL_EDGES`, per-producer tokens, and `IMPLEMENTED_TOGGLES` alignment in `watchtower/identity/registry.py`.
- `watchtower/contracts/approval_contract.md` (Owner B) — approval states (`pending_audit`), atomic consumption, outbox ownership, and §11 Q4 ACK semantics aligned with §8.
- `watchtower/contracts/policy_contract.md` & Wave 2 Sensitive-Action Policy Extension (Owner B) — Layer 3 Durable ACK verification (§4.1), `audit_ack_missing` / `approval_audit_pending` denials, and `policy_restart_outcome_observed`.
- `watchtower/contracts/toggle_redteam.md` (Owner A, frozen Wave 1) — `WATCHTOWER_SCOPED_DISABLE_AUDIT=1`, `WATCHTOWER_TEST_MODE=isolated_synthetic`, and `RedTeamProbeRecord`.

---

## 10. Unresolved-Decision Register (Pending Owner B / Joint Approval)

All Owner B–owned implementation choices remain explicitly open until jointly approved:

| # | Decision Topic | Proposed Default (Owner A Proposal — Not Approved) | Owners Required |
| :- | :--- | :--- | :--- |
| 1 | **Approval decision & consumption state machine** | Add `pending_audit` (non-consumable) on `POST /approvals` until `approval_decision_recorded` receives a verified Durable ACK; promote to `approved`/`denied` only after ACK; return `503` with `state: "pending_audit"` if Audit is unavailable (§8.2). | Owner B (Approval) + Owner A |
| 2 | **Approval transactional outbox feasibility & ownership** | Adopt a minimal local SQLite `audit_outbox` table inside `approval_interface` (atomic with decision & consumption commits) so `approval_decision_recorded` and `approval_consumed` survive crashes; or explicitly document the residual crash window if omitted in MVP (§8.3). | Owner B (Approval) + Owner A |
| 3 | **Restart outcome event ownership & recovery** | `tool_backend` is authoritative producer of `restart_execution_result` (ideally with a local SQLite outbox separate from `sim-state`); `policy_enforcement` emits `policy_restart_outcome_observed` (including `unknown`). Confirm whether Backend outbox is in MVP scope or documented as a crash-window limitation (§8.3). | Owner B (Backend/Policy) + Owner A |
| 4 | **Exact Policy interaction with Audit ACKs** | Policy submits `restart_authorization_intent` directly to Audit (verifies ACK #1 via §4.1); `approval_interface` submits `approval_consumed` (verifies ACK #2 via §4.1) and returns the ACK receipt (`ack_id`, `event_id`, `payload_sha256`, `persisted_at_utc`) to Policy so Policy verifies ACK #2 before Backend forwarding (§8.4). | Owner B (Policy/Approval) + Owner A |
| 5 | **Actor provenance & trusted human identity assertion** | Adopt `actor_provenance` enum (§3.1) with `asserted_human_approver` restricted to `source == "approval_interface"` + `approval_decision_recorded` + `actor == "oncall_engineer"` + `approval_id` correlation. Audit does not claim independent human authentication. | Joint (A + B) |
| 6 | **Per-event producer authorization** | Enforce the single-owner allowlist in §3.2–§3.3 (`403 producer_not_authorized` on violation) and `source == authenticated_identity`. | Owner B (Identity/Services) + Owner A (Audit) |
| 7 | **Closed event-type catalog sufficiency** | Confirm whether the 13-value closed catalog in §3.2 covers all required Wave 2 Approval, Policy, Gateway, Backend, and Harness audit events without gaps. | Joint (A + B) |
| 8 | **ACK authenticity mechanism** | Server-authenticated HTTPS (`TLS 1.2/1.3`) with local Watchtower Audit CA verification + `payload_sha256` receipt binding (no separate HMAC signing key or Audit outbound token). | Joint (A + B) |
| 9 | **Test-toggle & reason-code alignment** | When `WATCHTOWER_SCOPED_DISABLE_AUDIT=1` (`isolated_synthetic`), Audit returns `503 audit_disabled_test` (`durable_ack: false`, zero rows written) while keeping Layer 1 active; Layer 3 denies `restart_service` with `audit_ack_missing` (and `approval_audit_pending` if approval is not yet acknowledged). | Joint (A + B) |
