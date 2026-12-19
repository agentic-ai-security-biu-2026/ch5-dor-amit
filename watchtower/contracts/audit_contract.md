# Audit Event & Durable ACK Contract (Layer 5, Wave 2)

> **DRAFT — PENDING OWNER B REVIEW (Revision 4).**
> **Draft owner:** Owner A (`docs/TEAM_WORK_SPLIT.md` §4; updated ownership agreement: Owner A owns Layers 2, 4, and 5; Owner B independently owns Layers 6 and 7).
> **Reviewer:** Owner B (Layer 3 / Policy integration, Approval Interface, and Layer 6/7 boundary confirmation).
> **Status:** Not frozen, not approved. `watchtower/audit/` is **not yet implemented**. `restart_service` remains strictly disabled/denied (`RESTART_PATH_ENABLED = False` in `watchtower/policy/restart.py`, `tool_disabled` in Tool Backend) until all Wave 2 contracts, implementations, and security probes pass.

**Sources:** `docs/WATCHTOWER_DESIGN.md` §§5.1, 8.6, 12, 13, 14; `docs/IMPLEMENTATION_PLAN.md` §§5.5, 5.8, Phase 3 Layer 5; `docs/TEAM_WORK_SPLIT.md` §§2, 4; `watchtower/contracts/toggle_redteam.md` (`v1.0.0`, Rev 6); `watchtower/contracts/approval_contract.md` (`origin/owner-B`); `watchtower/contracts/identity_contract.md` (`origin/owner-B`); `watchtower/contracts/policy_contract.md` (`origin/owner-B`).

**Implementation baselines inspected for Revision 4:** `origin/main` (`e4b1564`, PR #12 Rev 3 merged) and `origin/owner-B` (`5745b91`: `policy/server.py`, `policy/restart.py`, `policy/state.py`, `approval/service.py`, `approval/store.py`, `approval/server.py`, `common/audit_client.py`, `common/audit_events.py`, `identity/registry.py`).

---

## 1. Purpose and Mandatory Invariants

This contract defines the normative HTTP/JSON interface between Watchtower event producers and the independent **Audit Service** (`audit_service`, Layer 5 — Logging & Audit Trail).

The following invariants are mandatory and non-negotiable:

1. **Independent runtime boundary:** `audit_service` runs as a separate service/process with dedicated, protected persistent storage isolated from `watchtower/simulation/` and Harness.
2. **Passive detective role:** Audit records events and returns persistence acknowledgements or narrowly scoped read-only receipt lookups. It **never** authorizes tools, approves actions, evaluates preconditions, or makes Layer 3 decisions.
3. **Distinct delivery states:** `generated`, `queued` (including a producer-side in-memory queue or outbox entry), and `durably_persisted` are strictly separate states.
4. **Queued is never durable:** A locally buffered in-memory queue entry or a producer-side outbox row is **never** a Durable ACK.
5. **Commit-before-ACK:** Audit returns a valid Durable ACK **only after** its SQLite persistence transaction has committed under the verified durability settings (§5 — future WP8 implementation requirement).
6. **Layer 3 owns fail-closed denial:** Policy Enforcement (Layer 3) — **not** Audit Service (Layer 5) — denies `restart_service` whenever a required Durable ACK is absent, invalid, timed out, or unverifiable.
7. **Restart gate preserved:** Nothing in this contract enables `restart_service`. Restart remains blocked (`RESTART_PATH_ENABLED = False`) until all Wave 2 contracts, implementations, and integration/security tests pass.
8. **No direct Harness → Audit path:** Harness has **no** direct network route, egress destination, or Layer 1 token for `audit_service`. Harness-originated observations are relayed exclusively through `policy_enforcement` (§3.4).
9. **Restart and recreation survival:** Committed audit records must survive both an `audit_service` process restart and a container recreation when using the documented persistent named Docker volume.
10. **Scenario-reset immunity:** Resetting synthetic incident scenarios (`watchtower/simulation/`) must **never** erase, truncate, or modify Audit history.

---

## 2. Schemas, Strict JSON Parsing, and Canonical Digest

This contract defines **four Audit schemas** — (1) Event Submission Request, (2) Persisted Audit Record, (3) Durable ACK Response, and (4) Read-Only Receipt Lookup Response (`GET /audit/receipts/{event_id}`, §4.2) — plus the **Harness Relay schema** (`POST /internal/audit-reports`, §3.4). Server-generated fields (`persisted_at_utc`, `ack_id`) are **never** part of the producer request schema and are **excluded** from `payload_sha256`.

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
  - Because secret-bearing payloads are rejected rather than mutated (§2.6), producer and Audit always hash the exact same validated request object.
- **Identifier formats:**
  - `event_id`: `^evt-[0-9a-f]{32}$` — producer-generated **128-bit random lowercase hexadecimal identifier** (e.g., `evt-` + 16 random bytes hex-encoded). Audit validates this exact syntax and uniqueness; it does not enforce RFC 4122 UUIDv4 version/variant bits.
  - `ack_id`: `^ack-[0-9a-f]{32}$` — server-generated **128-bit random lowercase hexadecimal identifier** assigned by `audit_service` upon first durable commit.

### 2.2 Schema 1: Event Submission Request (`POST /audit/events`)

Top-level fields are closed; any missing required field or unknown field (including `persisted_at_utc` or `ack_id`) is rejected with `400 invalid_event`.

| Field | Type | Required | Trust / Authority | Validation Rules |
| :--- | :--- | :---: | :--- | :--- |
| `schema_version` | string | Yes | Producer-supplied | Must equal `"1.0.0"`. |
| `event_id` | string | Yes | Producer-generated (uniqueness enforced by Audit) | `^evt-[0-9a-f]{32}$` (128-bit random lowercase hex). Must be reused identically on producer retries (§6). |
| `event_type` | string | Yes | Producer-supplied (allowlisted per caller) | Must be in the closed 13-event catalog (§3.2) **and** permitted for the authenticated `source` (§3.3). |
| `severity` | string | Yes | Producer-supplied (enum) | One of `info`, `warning`, `high`, `critical`. |
| `incident_id` | string \| null | Yes | Producer correlation | `^inc-[0-9a-f]{12,64}$` or `null` when no incident context exists (e.g., unauthenticated auth failure or pre-state alert rejection). |
| `source` | string | Yes | **Verified against Layer 1 identity** | Must exactly equal the authenticated Layer 1 caller identity (or `"anonymous_test"` only when Layer 1 is disabled in `isolated_synthetic` test mode). Mismatch returns `403`. |
| `actor` | string | Yes | Producer-reported (provenance-checked) | `^[a-z0-9_.-]{1,64}$` — principal responsible for the action. Must satisfy `actor_provenance` rules (§3.1). |
| `actor_provenance` | string | Yes | Producer-declared (validated against `source` & `event_type`) | Closed enum: `service_self`, `delegated_caller`, `asserted_human_approver`, `unauthenticated_caller`, `isolated_test_anonymous` (§3.1). |
| `action` | string | Yes | Producer-supplied | `^[a-z0-9_.-]{1,64}$` — e.g., `query_logs`, `restart_service`, `approval_decision`, `approval_consume`, `alert_validate`. |
| `decision` | string | Yes | Producer-supplied (enum) | One of `allow`, `deny`, `approved`, `denied`, `consumed`, `executed`, `failed`, `unknown`, `rejected`, `observed`. |
| `reason_code` | string | Yes | Producer-supplied | `^[a-z0-9_.-]{1,64}$` — machine-readable code (see cross-contract mapping in §7.2). |
| `correlation_id` | string \| null | Yes | Producer correlation | `^[A-Za-z0-9_-]{1,64}$` or `null` (e.g., `call_id`, `approval_id`, or `execution_id`; required non-null where mandated by §3.1–§3.2). |
| `occurred_at_utc` | string \| null | No | Untrusted producer clock | Strict UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` or `null`. Recorded as informational only; never overrides `persisted_at_utc`. Defaults to `null` if omitted (producers should include `null` explicitly for unambiguous canonical hashing). |
| `metadata` | object | Yes | Untrusted producer data (bounded) | Flat JSON object (`{}` allowed); max **16** keys; keys `^[a-z0-9_]{1,48}$`; scalar values only (`string` ≤ 256 chars, finite `int`/`float`, `bool`, or `null`); max **4 KiB** (`4,096` bytes) canonical UTF-8. |

> **Canonical-hash clarity for optional `occurred_at_utc`:** To prevent ambiguity between an omitted key and `"occurred_at_utc": null`, `occurred_at_utc` is included in the canonical dict **only as sent** by the producer; producers are recommended to always send `"occurred_at_utc": null` (or a UTC timestamp) explicitly so both sides hash identical key sets.

### 2.3 Schema 2: Persisted Audit Record (Audit Storage Only)

Stored by `audit_service` in its protected SQLite database (§5). Contains all validated request fields plus authoritative server-assigned fields:

| Field | Authority | Description |
| :--- | :--- | :--- |
| `event_id` | Producer (unique) | Primary idempotency key (`UNIQUE(event_id)`). |
| `ack_id` | **Server-generated** | Unique Durable ACK receipt identifier (`UNIQUE(ack_id)`, `^ack-[0-9a-f]{32}$`). |
| `persisted_at_utc` | **Server-assigned** | Authoritative UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) stamped by `audit_service` inside the commit transaction (§5.2). |
| `payload_sha256` | **Server-computed** | Canonical SHA-256 hex digest of the validated Event Submission Request (§2.1). |
| `authenticated_source` | **Authoritative (Layer 1)** | Authenticated caller identity from `Inbound.identify()` (verified equal to request `source`). |
| `schema_version`, `event_type`, `severity`, `incident_id`, `actor`, `actor_provenance`, `action`, `decision`, `reason_code`, `correlation_id`, `occurred_at_utc` | Validated request | Indexed core columns for internal persistence and receipt lookup. |
| `event_json` | Validated request | Exact canonical UTF-8 JSON bytes of the validated Event Submission Request (never returned by `GET /audit/receipts/{event_id}`). |

### 2.4 Schema 3: Durable ACK Response (`POST /audit/events` — `201 Created` or `200 OK`)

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

### 2.5 Schema 4: Read-Only Receipt Lookup Response (`GET /audit/receipts/{event_id}` — `200 OK`)

Returned **only** to the authenticated `policy_enforcement` identity over server-authenticated HTTPS (§4.2). Contains only minimum receipt and binding verification fields — **never** `event_json` or arbitrary `metadata`. **`incident_id` is required** (approved in Owner B review) so Policy verifies it directly against its own trusted incident state:

```json
{
  "ok": true,
  "durable_ack": true,
  "status": "durably_persisted",
  "event_id": "evt-9a1b2c3d4e5f4a6b8c9d0e1f2a3b4c5d",
  "ack_id": "ack-4f8c2a19e6b04d7a9c12e3f4567890ab",
  "payload_sha256": "<64 lowercase hex sha256>",
  "persisted_at_utc": "2026-12-18T12:00:00Z",
  "event_type": "approval_consumed",
  "authenticated_source": "approval_interface",
  "incident_id": "inc-3f9a1c2e5b7d4a6f8e0c1b2a3d4e5f60",
  "correlation_id": "apr-0123456789abcdef0123456789abcdef",
  "approval_id": "apr-0123456789abcdef0123456789abcdef",
  "call_id": "call-abcdef0123456789",
  "action_binding": "<64 lowercase hex sha256>"
}
```

For event types that do not carry `incident_id`, `approval_id`, `call_id`, or `action_binding`, those fields return `null`. For `approval_consumed`, **`incident_id`, `approval_id`, `call_id`, and `action_binding` are all required non-null strings** validated at ingestion time (§3.2).

### 2.6 Secret Rejection Rules (Defense-in-Depth)

- Producers must never place credentials, API keys (`TF_API_KEY`), service bearer tokens, approval secrets, raw `Authorization` headers, or private keys into `metadata` or any other field.
- As defense-in-depth, `audit_service` **rejects with `400 invalid_event`** (never persisting and never silently mutating payloads so `payload_sha256` remains exact):
  - Any `metadata` key containing sensitive names (`authorization`, `token`, `secret`, `password`, `api_key`, `private_key`).
  - Any string field value matching `Bearer ` prefixes, PEM private-key headers (`-----BEGIN ... PRIVATE KEY-----`), or raw credential patterns.

---

## 3. Actor Provenance, Authoritative Producers, Harness Relay, and Authorization

Authentication reuses the shared Layer 1 identity mechanism (`watchtower/identity/registry.py`, governed by `identity_contract.md`). Concrete token env-var names and `CALL_EDGES` live in `identity_contract.md` / `registry.py` (§9.2).

### 3.1 `source`, `actor`, and `actor_provenance` Trust Separation (Aligned with `SOURCE_RULES`)

Audit independently authenticates **only the calling service** (`source`). It separates service authentication from reported actor attribution via `actor_provenance`:

| `actor_provenance` | Meaning & Trust Basis | Validation Enforced by Audit |
| :--- | :--- | :--- |
| `service_self` | The authenticated service acted on its own behalf. | `actor` **must equal** authenticated `source`. Mismatch → `400 invalid_event`. |
| `delegated_caller` | The authenticated service reports an inbound service caller that **it** authenticated via Layer 1. Trust rests on `source`; Audit does not independently authenticate the upstream caller. | `actor` must be a known Watchtower service identity distinct from `source`. Required combinations: (a) `source == "approval_interface"`, `actor == "policy_enforcement"` for `approval_consume_attempted` and `approval_consumed`; (b) `source == "policy_enforcement"`, `actor == "harness"` for relayed `input_trust_rejected` and `harness_investigation_observed` (§3.4). |
| `asserted_human_approver` | `approval_interface` reports a human approver decision authenticated by `approval_interface` via Layer 1 (`oncall_engineer`, per `approval_contract.md` §3). **Audit does not claim it independently authenticated the human approver.** | Permitted **only** when `source == "approval_interface"` and `event_type == "approval_decision_recorded"`. Requires `actor == "oncall_engineer"` and non-null `correlation_id` matching `^apr-[0-9a-f]{32}$` (the corresponding approval record ID). |
| `unauthenticated_caller` | Enforcing service rejected an unauthenticated or invalid-token inbound request. | Permitted **only** for `event_type == "identity_auth_denied"` with `actor == "unauthenticated"`. |
| `isolated_test_anonymous` | Layer 1 is explicitly disabled on `audit_service` in `WATCHTOWER_TEST_MODE=isolated_synthetic`. | Permitted **only** when Layer 1 is disabled on `audit_service` and `source == "anonymous_test"`. Rejected (`403`) whenever Layer 1 is active. |

**Mandatory `SOURCE_RULES` summary for approval & relay events:**
- `approval_decision_recorded`: `source = approval_interface`, `actor = oncall_engineer`, `actor_provenance = asserted_human_approver`.
- `approval_consume_attempted`: `source = approval_interface`, `actor = policy_enforcement`, `actor_provenance = delegated_caller`.
- `approval_consumed`: `source = approval_interface`, `actor = policy_enforcement`, `actor_provenance = delegated_caller`.
- `input_trust_rejected` / `harness_investigation_observed`: `source = policy_enforcement`, `actor = harness`, `actor_provenance = delegated_caller` *(relayed, §3.4)*.

### 3.2 Authoritative Event-Type Catalog (13-Event Closed MVP Catalog)

Each state transition or observation has **one authoritative producer**, an explicitly defined relay path (`policy_enforcement` relaying `harness`), or boundary-local semantics (`identity_auth_denied`, `service_error_observed`) uniquely disambiguated by `source`.

| `event_type` | Authoritative Producer (`source`) | `actor` / `actor_provenance` | State Transition or Observation Recorded | Required `correlation_id` & Metadata Bindings |
| :--- | :--- | :--- | :--- | :--- |
| `approval_decision_recorded` | `approval_interface` ONLY | `oncall_engineer` / `asserted_human_approver` | On-call engineer recorded `approved` or `denied` decision. | `correlation_id = approval_id` (`^apr-[0-9a-f]{32}$`); `metadata.action_binding`. |
| `approval_consume_attempted` | `approval_interface` ONLY | `policy_enforcement` / `delegated_caller` | Failed, replayed, expired, or mismatched consumption attempt at the approval store. Records `reason_code = approval_expired` **when an expired approval is actually presented for consumption**. *(No passive-expiration event exists in MVP.)* | `correlation_id = approval_id`; `metadata.call_id`. |
| `approval_consumed` | `approval_interface` ONLY | `policy_enforcement` / `delegated_caller` | Authoritative atomic `approved -> consumed` transition persisted in approval store. | `incident_id` non-null; `correlation_id = approval_id`; **required** `metadata.call_id` and `metadata.action_binding` (all exposed by `GET /audit/receipts/{event_id}`). |
| `tool_policy_decision` | `policy_enforcement` ONLY | `policy_enforcement` / `service_self` | Layer 3 allow/deny decision for any tool call. | `correlation_id = call_id`. |
| `restart_authorization_intent` | `policy_enforcement` ONLY | `policy_enforcement` / `service_self` | Layer 3 passed identity, read-only approval check, and deterministic preconditions (consuming its diagnostic evidence, §8.1), and intends to consume `approval_id` for `restart_service`. | `correlation_id = call_id`; `metadata.approval_id`, `metadata.action_binding`. |
| `policy_restart_outcome_observed` | `policy_enforcement` ONLY | `policy_enforcement` / `service_self` | Policy's observed post-forwarding outcome: `executed` (Backend confirmed success), `failed` (Backend authoritatively confirmed failure with no restart side effect), `denied` / `rejected` (blocked by policy or request rejection), or `unknown` (outcome cannot be established). Only `executed` starts the 30-minute cooldown; `unknown` blocks until manual reconciliation (§8.1). | `correlation_id = call_id`; `metadata.approval_id`, optional `metadata.execution_id`. |
| `gateway_forward_observed` | `mcp_gateway` ONLY | `mcp_gateway` / `service_self` | MCP Gateway acceptance, schema/route rejection, or forwarding observation. | `correlation_id = call_id`. |
| `read_only_tool_executed` | `tool_backend` ONLY | `tool_backend` / `service_self` | Authoritative execution outcome of `query_logs`, `run_diagnostic`, or `read_config`. | `correlation_id = call_id`; `metadata.execution_id`. |
| `restart_execution_result` | `tool_backend` ONLY | `tool_backend` / `service_self` | **Authoritative** `restart_service` execution outcome at Tool Backend (`executed`, `failed` with confirmed no side effect, or `rejected`). | `correlation_id = call_id`; `metadata.approval_id`, `metadata.execution_id`. |
| `harness_investigation_observed` | `policy_enforcement` *(relayed from `harness`, §3.4)* | `harness` / `delegated_caller` | Authenticated Harness-reported investigation lifecycle or request-submission observation relayed by Policy. Never an authoritative claim that a backend operation executed. | `correlation_id = call_id` or `null`. |
| `input_trust_rejected` | `policy_enforcement` *(relayed from `harness`, §3.4)* | `harness` / `delegated_caller` | Authenticated Harness report that Layer 2 rejected malformed, wrong-service, or rebound-incident input at Harness ingress. **Does not claim Policy performed Layer 2 enforcement.** | `incident_id = null` (pre-state rejection); external alert ref or `null`. |
| `identity_auth_denied` | Enforcing service (`policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`) | `unauthenticated` / `unauthenticated_caller` | Layer 1 rejected missing, malformed, or wrong-scope bearer token at `source`'s inbound boundary. | `call_id` or `null`. |
| `service_error_observed` | Direct reporting service (`policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`) | `<source>` / `service_self` | Security-relevant dependency timeout or fail-closed error at `source`. | `call_id`, `approval_id`, or `null`. |

> **MVP expiration rule:** Passive time expiration of an unused approval does **not** emit a background Audit event in the MVP. Expiration is recorded via `approval_consume_attempted` (`reason_code = approval_expired`) when an expired approval is actually presented for consumption.

### 3.3 Least-Privilege Producer Allowlist and Server Authenticity

Each direct producer uses its own distinct Layer 1 service identity (never a shared Audit bearer token). **Harness is not a direct Audit producer and has no Audit token or edge.**

| Authenticated Caller (`source`) | Permitted `event_type` Values on `POST /audit/events` | Permitted Read Endpoints |
| :--- | :--- | :--- |
| `approval_interface` | `approval_decision_recorded`, `approval_consume_attempted`, `approval_consumed`, `identity_auth_denied`, `service_error_observed` | None |
| `policy_enforcement` | `tool_policy_decision`, `restart_authorization_intent`, `policy_restart_outcome_observed`, `harness_investigation_observed` *(relayed, `actor=harness`)*, `input_trust_rejected` *(relayed, `actor=harness`)*, `identity_auth_denied`, `service_error_observed` | `GET /audit/receipts/{event_id}` ONLY (§4.2) |
| `mcp_gateway` | `gateway_forward_observed`, `identity_auth_denied`, `service_error_observed` | None |
| `tool_backend` | `read_only_tool_executed`, `restart_execution_result`, `identity_auth_denied`, `service_error_observed` | None |

Any caller submitting an `event_type` outside its allowlist — or a request `source` not matching its authenticated Layer 1 identity — is rejected with `403 Forbidden` (`producer_not_authorized`). Any caller other than `policy_enforcement` attempting `GET /audit/receipts/{event_id}` is rejected with `403 Forbidden` (`producer_not_authorized`).

**Three distinct security properties on Audit endpoints:**
1. **Caller authentication to Audit (Layer 1):** Distinct `Authorization: Bearer <token>` validated via `Inbound.identify()` (constant-time lookup). Missing/invalid/disallowed tokens return `401 Unauthorized`.
2. **Audit server authenticity to caller (TLS):** A caller bearer token does not prove to Layer 3 or `approval_interface` that the HTTP response came from the genuine `audit_service`. **Proposed minimal design:** Server-authenticated HTTPS (`TLS 1.2/1.3`) between direct producers and `audit_service` (native HTTPS or a dedicated TLS sidecar reusing WP7's local Watchtower CA pattern), with callers verifying the server certificate and SAN against the Watchtower Audit CA bundle and rejecting redirects. Because responses return synchronously on the caller's HTTPS connection, `audit_service` requires **no** outbound bearer token, **no** HMAC signing key, and **no** Audit-to-producer network edge.
3. **ACK payload correlation:** `payload_sha256`, `event_id`, `ack_id`, `persisted_at_utc`, and (for `GET /audit/receipts/{event_id}`) `incident_id` and binding fields bind the receipt to the exact submitted transition (§4).

### 3.4 Harness Event Relay Contract (`POST /internal/audit-reports`)

Harness runs inside the OpenShell egress-constrained sandbox (WP7 / Layer 4) and must **not** receive a new egress destination or an Audit credential. The relay rides on the **existing** `Harness → TLS Sidecar (172.28.10.10:8443) → Policy (172.28.11.10:8093)` path.

> **Implementation status note:** Neither `origin/main` (`e4b1564`) nor `origin/owner-B` (`5745b91`) implements `POST /internal/audit-reports` yet (`policy/server.py` currently serves only `/tools/call` and `/healthz`). The specification below pins the contract for WP8 implementation.

#### 3.4.1 Architecture & Non-Interference Guarantee

- **Harness side:** Bounded in-memory queue (`put_nowait`, drops on full) drained by a dedicated daemon background worker thread (`watchtower/agent/audit_reporter.py` on `feat/wp8-harness-audit-reporter`), with a bounded flush deadline at CLI exit. **No Durable ACK dependency in Harness:** relay failure, timeout, queue-full, or non-2xx response never blocks, retries in the tool path, or alters `recorded_executions`, the report, stdout, or exit status.
- **TLS Sidecar:** Add exact-match `location = /internal/audit-reports` with `limit_except POST { deny all; }` and `client_max_body_size 8k`, proxying exclusively to `http://172.28.11.10:8093/internal/audit-reports`. **Zero OpenShell egress policy changes** (`infra/egress/harness-policy.yaml` stays byte-identical).
- **Policy side:** Authenticates the caller via `inbound.identify()`, validates the closed relay schema, **constructs the Audit event itself** (generating `event_id` and stamping `source = "policy_enforcement"`, `actor = "harness"`, `actor_provenance = "delegated_caller"`), and performs **synchronous bounded forwarding** to `POST /audit/events` on Policy's own thread (separate from `/tools/call` and never contacting MCP Gateway or Tool Backend).
- **Trust honesty:** Audit records this as an authenticated Harness report relayed by Policy. Audit does **not** independently observe the Harness event and does **not** claim that Policy performed Layer 2 enforcement.

#### 3.4.2 Authentication & Limits

- **Auth:** `Authorization: Bearer <WATCHTOWER_TOKEN_HARNESS>`. Verified via `inbound.identify()`. Missing/unknown token → `401 unauthorized`. Valid token for any identity other than `harness` → `403 forbidden`. **Identity-disabled fail-closed rule:** when Identity is disabled in isolated test mode and Policy identifies the caller as `anonymous_test`, `POST /internal/audit-reports` **must fail closed**: return HTTP `403 forbidden`, do **not** forward anything to Audit, do **not** create an Audit event, and never treat `anonymous_test` as `harness`.
- **Body cap:** Maximum raw request body **8 KiB** (`8,192` bytes). `Content-Length` validated with the existing `parse_content_length` helper (negative, non-numeric, or oversized → `400 invalid_request`).
- **JSON parsing:** Strict UTF-8 JSON object; reject duplicate keys, `NaN`/`Infinity`, unknown fields, and wrong types (`400 invalid_request`).
- **No free-text error/alert leakage:** `reason_code` must be a bounded machine-readable token (`^[a-z0-9_.-]{1,64}$`), never raw exception text or attacker-supplied alert content.

#### 3.4.3 Relay Request Schema (`POST /internal/audit-reports`)

Closed top-level object. Harness **cannot** supply `source`, `actor`, `actor_provenance`, `event_id`, `persisted_at_utc`, or `ack_id` (any unknown field → `400 invalid_request`).

| Field | Type | Required | Validation Rules |
| :--- | :--- | :---: | :--- |
| `event_type` | string | Yes | Must be `"input_trust_rejected"` or `"harness_investigation_observed"`. |
| `severity` | string | Yes | One of `info`, `warning`, `high`, `critical`. |
| `incident_id` | string \| null | Yes | `^inc-[0-9a-f]{12,64}$` or `null` (must be `null` for pre-state `input_trust_rejected`). |
| `action` | string | Yes | `^[a-z0-9_.-]{1,64}$` (e.g., `alert_validate`, `investigation_start`, `investigation_complete`). |
| `decision` | string | Yes | `"rejected"` (for `input_trust_rejected`) or `"observed"` (for `harness_investigation_observed`). |
| `reason_code` | string | Yes | `^[a-z0-9_.-]{1,64}$` (fixed reason code only; no free text). |
| `correlation_id` | string \| null | Yes | `^[A-Za-z0-9_-]{1,64}$` or `null`. |
| `occurred_at_utc` | string \| null | No | Strict UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` or `null`. |
| `metadata` | object | Yes | Flat JSON object; max **16** keys (`^[a-z0-9_]{1,48}$`); scalar values only (`string` ≤ 256 chars, finite `int`/`float`, `bool`, `null`); max **4 KiB** canonical UTF-8; forbidden sensitive key names rejected (§2.6). |

#### 3.4.4 Relay Response Schema & HTTP Status Mapping

Matches `policy/server.py`'s existing error/status conventions (`policy_contract.md`):

- **Success (`201 Created` on new Audit commit, `200 OK` on idempotent replay):**
  ```json
  {
    "ok": true,
    "relayed": true,
    "event_id": "evt-9a1b2c3d4e5f4a6b8c9d0e1f2a3b4c5d",
    "audit_status": "durably_persisted"
  }
  ```
- **Error:**
  ```json
  {
    "ok": false,
    "relayed": false,
    "error": {
      "code": "<error_code>",
      "message": "<sanitized message>",
      "retryable": false
    }
  }
  ```

| HTTP Status | Condition | Error `code` | `retryable` | Gateway / Backend Called? |
| :---: | :--- | :--- | :---: | :---: |
| `201` / `200` | Valid report relayed to Audit and durably accepted | *(none)* | — | Never |
| `400` | Invalid `Content-Length`, oversized body (>8 KiB), malformed/non-strict JSON, unknown field, disallowed `event_type`, invalid regex/type, or forbidden secret key/pattern | `invalid_request` | `false` | Never |
| `401` | Missing, malformed, or unrecognized Layer 1 bearer token | `unauthorized` | `false` | Never |
| `403` | Authenticated identity is not `harness` (including `anonymous_test` when Identity is disabled — no Audit event created or forwarded) | `forbidden` | `false` | Never |
| `404` | Path other than `/internal/audit-reports` (matches `policy/server.py`) | `invalid_request` | `false` | Never |
| `502` | Audit returned non-JSON or invalid ACK envelope | `internal_error` | `false` | Never |
| `503` | Audit unreachable, timed out, or returned `503 storage_unavailable` | `audit_unavailable` | `true` | Never |
| `503` | Audit returned `503 audit_disabled_test` | `audit_disabled_test` | `false` | Never |

> **Timeout ordering (no concrete numbers frozen before measurement):** Harness relay client timeout `>` Sidecar relay `proxy_read_timeout` `>` Policy→Audit forwarding timeout (recommended `3s–5s` pending SQLite `synchronous=FULL` latency measurement).

#### 3.4.5 Owner A Implementation Clarifications (MVP — WP8-A4b)

These clarifications record finalized MVP behavior without changing the frozen 13-event catalog or the §3.4.3 request schema:

- **Best-effort relay idempotency:** Harness submits each queued report **at most once** and must not automatically retry a failed or timed-out relay request. Policy generates a fresh server-side `event_id` for each accepted `POST /internal/audit-reports` and uses that same `event_id` and canonical payload throughout that single relay operation. Audit's `200 idempotent_replay` applies only when Audit receives the same `event_id` again. Two identical Harness `POST`s are distinct reports with distinct `event_id`s; an ambiguous post-commit timeout may therefore result in a duplicate if separately resubmitted. No `Idempotency-Key`, client-supplied `event_id`, or exactly-once claim is added for this MVP.
- **Relay saturation response:** When the independent relay per-identity rate/concurrency guard rejects a request, Policy returns HTTP **`503`** with `error.code = "audit_unavailable"` and `error.retryable = true` (**no HTTP `429`**). `retryable = true` classifies the failure as transient only and does not authorize automatic Harness retries in this MVP. The relay guard remains isolated from `/tools/call`'s Layer 7 `TokenBucketLimiter` and `CircuitBreaker`.
- **Success response schema:** Keep the exact four-field §3.4.4 success response (`ok`, `relayed`, `event_id`, `audit_status: "durably_persisted"`). Do not expose Audit Durable ACK internals (`ack_id`, `payload_sha256`, `durable_ack`, or `persisted_at_utc`).

---

## 4. Durable ACK Contract and Read-Only Receipt Verification

### 4.1 Direct Submission Verification (`POST /audit/events` — Fail Closed)

A direct producer submitting an event (e.g., Policy for ACK #1, Approval for `approval_decision_recorded` / `approval_consumed`) treats the HTTP response as a valid **Durable ACK** **if and only if ALL** of the following hold simultaneously:

1. Transport succeeded over server-authenticated HTTPS (certificate verified against trusted Watchtower Audit CA; redirects rejected).
2. HTTP status is `201` (new durable commit) or `200` (verified idempotent replay).
3. Response body is strictly valid JSON (§2.1) with `ok is True`, `durable_ack is True`, and `status == "durably_persisted"`.
4. `ack_id` matches `^ack-[0-9a-f]{32}$` and `persisted_at_utc` is a valid UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
5. `event_id` exactly equals the submitted `event_id`.
6. `payload_sha256` exactly equals the caller's locally computed canonical SHA-256 digest of the submitted Event Submission Request (§2.1).

Any response failing any check (including HTTP `202 Accepted`, non-JSON body, missing field, digest mismatch, timeout, or `503`) is **not** a Durable ACK.

### 4.2 Read-Only Receipt Lookup (`GET /audit/receipts/{event_id}` — Owner B Option A)

To eliminate reliance on an unverified ACK receipt forwarded through `approval_interface`, Policy Enforcement **independently verifies ACK #2 directly against `audit_service`** using this narrowly scoped, strictly read-only endpoint:

- **Authorization:** Exclusively `policy_enforcement` Layer 1 identity (`401` on missing/invalid token; `403 producer_not_authorized` for any other caller, including `approval_interface`, `mcp_gateway`, `tool_backend`, or `harness`).
- **Transport:** Server-authenticated HTTPS with Watchtower Audit CA verification; redirects rejected.
- **No general read/query access:** There are **no** list, search, filter, or full-payload export endpoints on `audit_service`. Only exact lookup by `event_id` (`^evt-[0-9a-f]{32}$`) is permitted.
- **Passive semantics:** Strictly read-only. It does not mutate Audit state, authorize tools, or make Layer 3 decisions. No HMAC or signing key is used in the MVP.
- **Response (`200 OK`):** Schema 4 (§2.5) containing `ok`, `durable_ack`, `status`, `event_id`, `ack_id`, `payload_sha256`, `persisted_at_utc`, `event_type`, `authenticated_source`, `incident_id`, `correlation_id`, `approval_id`, `call_id`, and `action_binding`.
- **Policy's independent ACK #2 verification rules (all must pass before Backend forwarding):**
  1. Valid server-authenticated HTTPS `200 OK` strictly parsed JSON with `ok is True`, `durable_ack is True`, and `status == "durably_persisted"`.
  2. `ack_id` matches `^ack-[0-9a-f]{32}$`, `payload_sha256` is 64 lowercase hex characters, and `persisted_at_utc` is valid UTC ISO-8601.
  3. `event_id` equals the `approval_consumed` `event_id` returned by `approval_interface` (validated to match `^evt-[0-9a-f]{32}$` before calling Audit).
  4. `event_type == "approval_consumed"`.
  5. `authenticated_source == "approval_interface"`.
  6. **`incident_id == Policy's trusted incident_id`** (added in Rev 4).
  7. `correlation_id == expected approval_id`.
  8. `approval_id == expected approval_id`, `call_id == expected call_id`, and `action_binding == expected action_binding` (recomputed by Policy from the submitted `restart_service` arguments).

If **any** check fails (including `404 receipt_not_found`, `503 audit_disabled_test`, `503 storage_unavailable`, timeout, or any binding/`incident_id` mismatch), Policy **fails closed**, denies `restart_service` with `audit_ack_missing`, and forwards **zero** requests to MCP Gateway or Tool Backend.

### 4.3 Three Distinct ACK Verification Roles

| Component | Role in Durable ACK Lifecycle |
| :--- | :--- |
| **`audit_service` (Layer 5)** | Validates requests, commits durably (`COMMIT` before response), returns Durable ACK on `POST /audit/events`, and serves read-only receipt lookups on `GET /audit/receipts/{event_id}` to `policy_enforcement` only. |
| **`approval_interface` (Layer 3 / Approval)** | Persists approval decisions and atomic `approved -> consumed` transitions with local SQLite `audit_outbox` rows, submits `approval_decision_recorded` and `approval_consumed` to Audit, replays undelivered rows with identical `event_id`, and returns the `approval_consumed` `event_id` to Policy. |
| **`policy_enforcement` (Layer 3)** | Directly submits and verifies **ACK #1** (`restart_authorization_intent` on `POST /audit/events`), calls `approval_interface` to consume, and **independently verifies ACK #2** directly via `GET /audit/receipts/{event_id}` (including `incident_id`) before forwarding to MCP Gateway. Owns all fail-closed denials. |

### 4.4 Audit HTTP Status and Error Semantics

| Endpoint | HTTP Status | Condition | `durable_ack` | Audit Error `code` | Retryable? | Notes |
| :--- | :---: | :--- | :---: | :--- | :---: | :--- |
| `POST /audit/events` | `201` | New event durably committed | `true` | *(none)* | No | `idempotent_replay: false`. |
| `POST /audit/events` | `200` | Identical retry of already-committed `event_id` (same `payload_sha256`) | `true` | *(none)* | No | Returns original `ack_id` and `persisted_at_utc`; `idempotent_replay: true`. |
| `POST /audit/events` | `400` | Invalid/non-strict JSON, duplicate keys, `NaN`/`Infinity`, unknown fields, schema/provenance violation, oversized body/metadata, or forbidden secret key/pattern | `false` | `invalid_event` | No | Event not persisted. |
| `GET /audit/receipts/{event_id}` | `200` | Committed event found for authenticated `policy_enforcement` | `true` | *(none)* | No | Minimum receipt + `incident_id` + binding summary (§2.5). |
| `GET /audit/receipts/{event_id}` | `400` | Malformed `event_id` path parameter | `false` | `invalid_event_id` | No | Syntax check before lookup. |
| `GET /audit/receipts/{event_id}` | `404` | No committed event exists with `event_id` | `false` | `receipt_not_found` | No | Layer 3 denies `restart_service` (`audit_ack_missing`). |
| Both | `401` | Missing, malformed, or unrecognized Layer 1 bearer token | `false` | `unauthorized` | No | Request rejected before handler logic. |
| Both | `403` | Disallowed `event_type`, `source` mismatch, `isolated_test_anonymous` with Layer 1 active, or non-Policy caller on receipt endpoint | `false` | `producer_not_authorized` | No | Request rejected. |
| `POST /audit/events` | `409` | Same `event_id` already committed with a **different** `payload_sha256` | `false` | `event_id_conflict` | No | Existing record untouched; never overwritten. |
| Both | `503` | Layer 5 disabled via authorized isolated test toggle (`WATCHTOWER_SCOPED_DISABLE_AUDIT=1`) | `false` | `audit_disabled_test` | No | Nothing persisted; Layer 3 denies `restart_service` (`audit_ack_missing`). |
| Both | `503` | SQLite/storage failure or locked database timeout | `false` | `storage_unavailable` | Yes (same `event_id`) | No ACK issued; Layer 3 denies `restart_service` if unverified. |
| Both | Timeout / ConnErr | Audit unreachable or timed out | *(none)* | *(client-side)* | Yes (same `event_id`, bounded) | Never treated as ACK; Layer 3 denies `restart_service`. |

`GET /healthz` returns `200 {"ok": true, "component": "audit-service", "audit_enabled": true|false}` (unauthenticated liveness check only; never returns event data).

---

## 5. Persistence Design and Durability Boundary (Future WP8 Acceptance Criteria)

> **Status note (evidence vs. criteria):** `watchtower/audit/` does **not** exist yet. SQLite `WAL`, `synchronous = FULL`, filesystem permissions, commit-before-ACK, and application-level append-only rules are **future WP8 implementation acceptance criteria**, not evidence of current implementation. (By contrast, `approval_interface`'s `audit_outbox` and `pending_audit` table already exist on `origin/owner-B` @ `5745b91`, though periodic replay is not yet scheduled — see §8.3.)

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
| **Synchronous Commit-Before-ACK** | `audit_service` | All accepted events (`POST /audit/events`). Audit maintains **no** async write-behind queue. | Yes (once `COMMIT` completes) | **Yes** — only after verified HTTP `201`/`200` (§4.1) or verified `GET /audit/receipts/{event_id}` (§4.2). |
| **Bounded In-Memory Queue** (`queued`) | Producer | Best-effort non-critical observations only: `harness_investigation_observed`, `input_trust_rejected` (Harness side before relay), `gateway_forward_observed`, `read_only_tool_executed`, `tool_policy_decision` (read-only/deny), `identity_auth_denied`, `service_error_observed`, `policy_restart_outcome_observed`. | **No** (may drop on producer crash, buffer overflow, or exit deadline) | **Never.** |
| **Durable Producer-Side Outbox** (`queued`, locally durable) | Producer owning critical state transition | Critical state transitions whose audit record must survive a producer crash after local commit: `approval_decision_recorded`, `approval_consume_attempted`, and `approval_consumed` (`approval_interface`, implemented on `origin/owner-B`); `restart_execution_result` (`tool_backend` — ledger/outbox design tracked for restart enablement). | **Yes** (committed atomically with local state transition) | **Never** — becomes `durably_persisted` only after delivery to Audit yields a verified Durable ACK (§4.1). |

**Producer retry rules:**
- Producers **must reuse the exact same `event_id` and canonical payload** on every retry (including outbox replay after crash recovery).
- Retryable errors: `503 storage_unavailable`, connection error, or client timeout (recommended bounded client timeout: `3s`–`5s`).
- Non-retryable errors: `400`, `401`, `403`, `404`, `409`, `503 audit_disabled_test`.

---

## 7. Audit Toggle, Layer 3 Interaction, and Reason-Code Alignment

### 7.1 Scoped Toggle Behavior (`toggle_redteam.md` Rev 6)

- `audit_service` loads scoped toggles via `load_service_toggles("audit_service", env)` from `watchtower/contracts/toggle_redteam.py`. Raw `DISABLE_LAYERS` is rejected at startup.
- Permitted scoped toggles on `audit_service` (per `SERVICE_ALLOWED_TOGGLES`): `LayerId.IDENTITY` (`WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`) and `LayerId.AUDIT` (`WATCHTOWER_SCOPED_DISABLE_AUDIT=1`), each requiring `WATCHTOWER_TEST_MODE=isolated_synthetic`.
- **Independence:**
  - Disabling Layer 5 (`WATCHTOWER_SCOPED_DISABLE_AUDIT=1`) **must not** disable Layer 1 caller authentication (`Inbound.identify()` still runs unless `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` is also set).
  - When Layer 5 is disabled, `audit_service` logs a startup `WARNING`, accepts authenticated requests, **writes zero rows to SQLite**, and returns `503` with `durable_ack: false`, `error.code: "audit_disabled_test"` (no `ack_id`).
  - When Layer 3 is enabled and Layer 5 is disabled, Policy Enforcement receives `503 audit_disabled_test` (no Durable ACK) and **denies `restart_service` with `audit_ack_missing`**.
  - In **Layer 5 Single-Layer Isolation** (`DISABLE_LAYERS=identity,input_trust,tool_policy,network_egress`, Layer 5 enabled): a safe, non-destructive probe (never `restart_service`) submits an event and verifies durable persistence in SQLite with actor, action, decision/result, timestamp, and incident context.

### 7.2 Cross-Contract Reason-Code Mapping

Audit HTTP error codes describe **Audit service responses** only. Layer 3 Policy denial reason codes describe **authorization denials** returned by `policy_enforcement`:

| Layer 3 Policy Denial Reason Code | Triggering Condition (Approval / Precondition / Policy / Audit) | Related Audit HTTP Status / Error Code | Current Status |
| :--- | :--- | :--- | :--- |
| `invalid_argument` | Malformed `call_id`, `incident_id`, `approval_id` (on non-restart tool), unknown argument name, or invalid `restart_service` args (`policy/engine.py`, `policy/restart.py`). | *(N/A — Policy validation)* | Implemented (`policy/engine.py`, `policy/restart.py`) |
| `tool_not_enabled` | `restart_service` requested while `RESTART_PATH_ENABLED = False` (`policy/engine.py`, `policy/restart.py`). | *(N/A — Closed restart gate)* | Implemented (`policy/engine.py`) |
| `approval_missing` | `approval_id` absent, malformed, or does not exist in `approval_interface`. | *(N/A — Approval check)* | Implemented on `origin/owner-B` (`restart.py`, `approval/service.py`) |
| `approval_expired` | Current clock `>= expires_at` (also recorded on `approval_consume_attempted` when presented). | *(N/A — Approval check)* | Implemented on `origin/owner-B` (`approval/service.py`) |
| `approval_audit_pending` | Approval exists in `pending_audit` (decision event lacks verified Durable ACK). | `503 audit_disabled_test` / `503 storage_unavailable` / timeout on `approval_decision_recorded` | Implemented on `origin/owner-B` (`approval/service.py`) |
| `approval_already_consumed` | Approval state is already `consumed` (replay or concurrent consume). | *(N/A — Approval atomic check)* | Implemented on `origin/owner-B` (`approval/service.py`) |
| `approval_unavailable` | `approval_interface` unreachable, timed out, or returned error during check/consume. | *(N/A — Approval transport error)* | Proposed (Wave 2) |
| `precondition_failed` | Trusted deterministic precondition failed (missing, stale >10 min, future, or **already-consumed** diagnostic evidence; active 30-min cooldown; or `UNKNOWN` restart awaiting manual reconciliation). | *(N/A — Policy precondition check)* | Partially implemented on `origin/owner-B` (evidence consumption gap, §8.1) |
| `audit_ack_missing` | ACK #1 (`POST /audit/events`) or ACK #2 (`GET /audit/receipts/{event_id}`) missing, invalid, mismatched (including `incident_id`), timed out, or Audit disabled/unavailable. | `503 audit_disabled_test`, `503 storage_unavailable`, `404 receipt_not_found`, `400`/`401`/`403`/`409`, timeout | Partially implemented on `origin/owner-B` (receipt lookup pending WP8) |

---

## 8. Approval & Restart Flow: Safety, Evidence Consumption, Outbox, and Recovery

### 8.1 Safety, Fresh Evidence Consumption, Cooldown, and `UNKNOWN` Semantics

This contract explicitly separates:

- **Safety guarantee (enforced fail-closed by Layer 3):** No `restart_service` call ever reaches MCP Gateway or Tool Backend unless (a) approval is usable and atomically consumed, and (b) Policy holds verified ACK #1 (`POST /audit/events` for `restart_authorization_intent`) and independently verified ACK #2 (`GET /audit/receipts/{event_id}` for `approval_consumed`, including `incident_id`).
- **Audit-completeness guarantee (depends on producer-side transactional outbox):** Critical local state transitions (`approval_decision_recorded`, `approval_consume_attempted`, `approval_consumed`, `restart_execution_result`) must not disappear from the Audit trail if the owning service crashes immediately after committing local state.
- **Fresh evidence consumption boundary (approved Rev 4 rule):**
  - **Every `restart_service` attempt that passes Step 2 preconditions and reaches the post-precondition stage (Step 3 ACK #1) consumes its `evidence_ref`**, regardless of the eventual outcome (`audit_ack_missing` at ACK #1/ACK #2, Approval denial/failure, `executed`, `failed`, `rejected`, or `unknown`).
  - Once consumed, that `evidence_ref` **cannot** satisfy Step 2 preconditions for any subsequent restart attempt. A new attempt requires a **new** `run_diagnostic` (`check=health_check`, `status=critical`, `service_status=down`) stamped by Tool Backend within the provisional **10-minute** freshness window (`EVIDENCE_MAX_AGE`).
  - *Implementation alignment note:* On `origin/owner-B` (`5745b91`), `watchtower/policy/state.py` (`diagnostic_evidence`) and `watchtower/policy/restart.py` do **not** yet mark evidence consumed; this is an approved follow-up code change.
- **Restart outcome & cooldown rules:**
  - `executed` (Backend confirmed success): starts the provisional **30-minute** per-service cooldown (`RESTART_COOLDOWN`).
  - `failed` (Backend authoritatively confirmed failure with **no restart side effect**): does **not** start the cooldown, but any new attempt requires a **new** one-time approval and **fresh** (unconsumed) diagnostic evidence.
  - `denied` / `rejected`: action did not proceed due to policy or request rejection.
  - `unknown` (execution outcome cannot be established): **blocks further restarts until explicit manual reconciliation**, regardless of elapsed cooldown. **No automatic retry is allowed.**

### 8.2 Approval Decision State (`pending_audit`) and `consume` `503` Semantics

- **On `POST /approvals` (`approval_interface`):** Commits the new approval record locally in `state = "pending_audit"` atomically with an `audit_outbox` row for `approval_decision_recorded` (fixed `event_id`).
  - **On verified Durable ACK:** promotes `pending_audit -> approved` (or `denied`), marks outbox row `delivered = 1`, returns `201`.
  - **On Audit failure/timeout/`503`:** record **remains `pending_audit`** (cannot be consumed; Policy denies with `approval_audit_pending`). Returns `503 audit_ack_missing` with `approval_id`, `state: "pending_audit"`, and `retryable: true` (the caller may retry decision promotion via outbox replay).
- **On `POST /approvals/<id>/consume` (`approval_interface`):** Atomically commits `approved -> consumed` together with the `approval_consumed` `audit_outbox` row, releases the DB lock, then calls Audit.
  - **If Audit fails/times out/returns `503`:** returns **`503 audit_ack_missing` with `retryable: false`** (approved Rev 4 rule). `retryable: false` is mandatory because the approval is **already committed as `consumed`** — retrying `POST /approvals/<id>/consume` will only return `403 approval_already_consumed`. Policy must **not** call MCP Gateway or Tool Backend; `approval_interface`'s outbox delivers `approval_consumed` asynchronously.
  - *Implementation mismatch on `origin/owner-B` (`5745b91`):* `watchtower/approval/service.py:175` sets `retryable = reason == "audit_ack_missing"`, which currently emits `retryable: true` on `consume()`'s `503` (line 354–356). This must be changed to `retryable: false` for `consume()`.

### 8.3 Transactional Outbox and Periodic Replay

- **`approval_interface` SQLite outbox (implemented on `origin/owner-B` @ `5745b91`):**
  - `audit_outbox` (`event_id PRIMARY KEY`, `approval_id`, `event_type`, `payload_json`, `payload_sha256`, `created_at`, `delivered`, `ack_id`, `persisted_at_utc`) is written inside the **same `BEGIN IMMEDIATE` transaction** as the approval state change (`create`, `consume`, and failed `consume` attempt).
  - HTTP delivery to Audit runs **after `COMMIT`**, with no SQLite lock held. A row is marked `delivered = 1` only after a verified Durable ACK (§4.1).
  - **Idempotent replay invariant:** Every replay sends the exact committed `payload_json` and **original `event_id`**. Duplicate delivery yields `200 OK` (`idempotent_replay: true`) with the original `ack_id` and `persisted_at_utc`.
  - **Required replay schedule (Rev 4 approved rule):** `ApprovalService.replay()` must run **both at server startup and periodically while running** (bounded background interval, never holding DB locks across HTTP, clean shutdown).
  - *Implementation mismatch on `origin/owner-B` (`5745b91`):* `watchtower/approval/server.py:158` calls `service.replay()` **at startup only**; periodic replay while running is not yet scheduled.
- **`restart_execution_result` crash window (`tool_backend`):**
  - `tool_backend` is the only component that executes the restart and knows the authoritative outcome. On `origin/owner-B`, `watchtower/tools/ledger.py` provides an intent-before-effect restart ledger; combining restart outcome persistence with an outbox row separate from scenario-resettable `sim-state` eliminates the crash window for `restart_execution_result`. Until that outbox is wired, audit completeness on Backend crash relies on pre-committed `restart_authorization_intent` + `approval_consumed` plus Policy's `policy_restart_outcome_observed` (`unknown`). In all cases, **restart is never automatically retried after `UNKNOWN`.**

### 8.4 End-to-End Fail-Closed Sequence (Updated ACK #2 & Evidence Consumption Flow)

| Step | Owner Service | Local State Transition | Authoritative Audit Event | Durable ACK Required Before Next Step? | Crash / Audit-Unavailable Behavior | Recovery & Final State |
| :-: | :--- | :--- | :--- | :---: | :--- | :--- |
| **1** | `approval_interface` | Persist `pending_audit` (+ outbox row) → promote to `approved`/`denied` on ACK | `approval_decision_recorded` | **Yes** (before `approved` becomes usable) | Return `503` (`state: pending_audit`, `retryable: true`); Policy cannot consume (`approval_audit_pending`) | Startup + periodic outbox replay with same `event_id` promotes if unexpired |
| **2** | `policy_enforcement` | Layer 1 auth + read-only approval check + deterministic preconditions (unconsumed 10-min diagnostic evidence, 30-min cooldown, no unresolved `UNKNOWN`) | On deny: `tool_policy_decision` (`deny`) | No (best-effort in-memory queue on deny) | Policy returns `403` (`precondition_failed` / `approval_*`) | Approval remains `approved`; evidence remains unconsumed |
| **3** | `policy_enforcement` | **Post-precondition boundary:** consume `evidence_ref` + emit intent | `restart_authorization_intent` | **Yes (ACK #1 via `POST /audit/events`)** | Policy denies `restart_service` (`audit_ack_missing`); `approval_interface` is **not** called | Approval remains `approved`; **`evidence_ref` stays consumed** (new diagnostic required) |
| **4** | `approval_interface` (called by `policy_enforcement`) | Atomic `approved -> consumed` (+ outbox row for `approval_consumed` in same local SQLite tx); submit `approval_consumed` to Audit | On failed consume (incl. expired): `approval_consume_attempted`; on success: `approval_consumed` | **Yes (returns `event_id` to Policy)** | On failed consume: `403`/`404`. If consume commits but Audit fails/crashes: return **`503 audit_ack_missing` (`retryable: false`)**; Policy denies, Backend **never** called | Approval stays `consumed`; `evidence_ref` stays consumed. Startup + periodic outbox replay delivers `approval_consumed` with same `event_id` |
| **5** | `policy_enforcement` → `audit_service` | **Independent ACK #2 lookup:** `GET /audit/receipts/{event_id}` and compare `incident_id` + all binding fields (§4.2) | *(Reads committed `approval_consumed` receipt)* | **Yes (ACK #2 verified directly by Policy)** | `404 receipt_not_found`, `503`, timeout, or any binding/`incident_id` mismatch → Policy denies (`audit_ack_missing`); Backend **never** called | Approval stays `consumed`; `evidence_ref` stays consumed; zero Backend side effects |
| **6** | `policy_enforcement` → `mcp_gateway` → `tool_backend` | Record open attempt (`UNKNOWN` until outcome recorded), forward & execute `restart_service` | `gateway_forward_observed` (Gateway); `restart_execution_result` (Backend) | *(Pre-restart ACKs already verified)* | Gateway/Backend timeout or crash → attempt stays open (`UNKNOWN`); **never auto-retry** | Approval & `evidence_ref` stay consumed. Backend outbox (when wired) replays `restart_execution_result` |
| **7** | `policy_enforcement` | Record Policy-observed outcome (`executed`, `failed`, `denied`, `rejected`, or `unknown`) | `policy_restart_outcome_observed` | Best-effort bounded retry (same `event_id`) / in-memory queue | Logged/queued locally if Audit transiently unavailable; **never auto-retry `restart_service`** | Only `executed` starts 30-min cooldown; `failed` needs new approval + fresh evidence; `unknown` blocks until manual reconciliation |

---

## 9. Acceptance Criteria, Implementation Alignment, and Cross-Contract Decisions

### 9.1 Future WP8 Implementation Acceptance Criteria (Not Yet Implemented)

1. **Five-schema separation & strict JSON:** Reject `persisted_at_utc`/`ack_id` in Audit requests, unknown fields, duplicate JSON keys, `NaN`/`Infinity`, invalid `schema_version`/`event_id`/`event_type`, >16 KiB Audit body (>8 KiB relay body), >4 KiB or >16-key metadata, and forbidden secret keys/patterns (`400`).
2. **Canonical digest exactness:** Producer and Audit compute identical `payload_sha256` over the validated request schema (excluding server-assigned fields).
3. **Caller auth, `SOURCE_RULES`, & single-owner allowlist:** Reject missing/wrong token (`401`), spoofed `source` or out-of-scope `event_type` (`403`), invalid `actor_provenance` combinations (`400`/`403`), `asserted_human_approver` from any service other than `approval_interface`, and `approval_consume_attempted` / `approval_consumed` without `actor = policy_enforcement` and `actor_provenance = delegated_caller`.
4. **Harness relay path & non-interference:** Harness has no Audit token, no `CALL_EDGES` entry to `audit_service`, and no new OpenShell egress destination. `POST /internal/audit-reports` enforces §3.4 auth (including failing closed with `403 forbidden` and zero Audit events when Policy identifies the caller as `anonymous_test`), closed schema, 8 KiB limit, and status mapping. Relay failures/timeouts/queue-full never block or alter Harness tool execution, reports, or exit code.
5. **Independent ACK #2 receipt verification:** `GET /audit/receipts/{event_id}` returns `200` with Schema 4 fields (including **`incident_id`**) ONLY to `policy_enforcement` (`403` for all other callers, `404` for unknown `event_id`), returns zero `event_json`/arbitrary metadata, and causes Policy to fail closed (`audit_ack_missing`) on any mismatch.
6. **Fresh evidence consumption & `retryable: false`:** Post-precondition restart attempts consume `evidence_ref` regardless of outcome; `POST /approvals/<id>/consume` returns `503` with `retryable: false` when Audit ACK fails after local consume; `approval_interface` runs startup + periodic outbox replay with identical `event_id`.
7. **Startup & per-connection SQLite durability:** Verified `WAL` at startup and `synchronous = FULL` per connection; `0700`/`0600` permissions; `persisted_at_utc` assigned inside `BEGIN IMMEDIATE`; ACK sent only after `COMMIT`; application-level append-only enforcement.
8. **Restart, recreation & scenario-reset survival:** Committed rows survive `audit_service` restart and container recreation on `audit-data`; scenario reset leaves Audit rows untouched.
9. **Idempotency & conflict:** Exact retry with same `event_id` + `payload_sha256` returns `200` with original `ack_id` and `persisted_at_utc`; same `event_id` with altered payload returns `409` without mutating stored data.
10. **Storage failure, toggle independence & detective probe:** Storage failure returns `503 storage_unavailable`; `WATCHTOWER_SCOPED_DISABLE_AUDIT=1` (`isolated_synthetic`) keeps Layer 1 active, writes zero rows, and returns `503 audit_disabled_test`; with Layers 1–4 disabled in isolated synthetic mode, a safe non-restart probe is durably recorded; with Layer 3 enabled and Layer 5 disabled/unavailable, `restart_service` is denied with `audit_ack_missing`.

### 9.2 Verified Implementation Alignment Table (`origin/main` vs. `origin/owner-B` vs. Intended Contract)

| Component / File | `origin/main` (`e4b1564`) | `origin/owner-B` (`5745b91`) | Required Change for WP8 Alignment |
| :--- | :--- | :--- | :--- |
| `watchtower/identity/registry.py` | No `tool_backend` or `approval_interface` tokens; no `audit_service` edges; no `LayerId.AUDIT`. | Has `WATCHTOWER_TOKEN_TOOL_BACKEND`, `WATCHTOWER_TOKEN_APPROVAL_INTERFACE`, `policy_enforcement -> (mcp_gateway, approval_interface, audit_service)`, `mcp_gateway -> (tool_backend, audit_service)`, `tool_backend -> (audit_service,)`, `approval_interface -> (audit_service,)`; **no** `harness -> audit_service`. Missing `LayerId.AUDIT` in `IMPLEMENTED_TOGGLES`. | Merge Owner B identity edges + add `LayerId.AUDIT` when `audit_service` lands. |
| `watchtower/common/audit_events.py` | Not on `main`. | `SOURCE_RULES` covers `approval_interface` and `policy_enforcement` (3 tool/restart types, `service_self` only). | Add `input_trust_rejected` + `harness_investigation_observed` with `delegated_caller` (`actor=harness`) under `policy_enforcement`, plus `mcp_gateway` / `tool_backend` rules. |
| `watchtower/common/audit_client.py` | Not on `main`. | `POST /audit/events` only (no receipt lookup). | Add `GET /audit/receipts/{event_id}` lookup and Schema 4 verification (including `incident_id`). |
| `watchtower/policy/server.py` | `/tools/call` and `/healthz` only. | `/tools/call` and `/healthz` only; no `POST /internal/audit-reports`. | Add `POST /internal/audit-reports` (§3.4) reusing `inbound.identify()` and `parse_content_length`. |
| `watchtower/policy/restart.py` & `policy/state.py` | Not on `main`. | `RESTART_PATH_ENABLED = False`; reads relayed `body["ack"]` via `UnavailableAckVerifier`; `diagnostic_evidence` is **not** marked consumed. | Switch ACK #2 to `event_id` + `GET /audit/receipts/{event_id}` (verify `incident_id`); mark `evidence_ref` consumed at Step 3 post-precondition boundary. |
| `watchtower/approval/service.py` & `approval/server.py` | Not on `main`. | Implements `pending_audit` + `audit_outbox` + startup `replay()`. **Mismatches:** (1) `consume()` `503` emits `retryable: true` (`service.py:175,354-356`); (2) no periodic replay loop (`server.py:158`); (3) returns `ack` instead of `event_id` (`service.py:358`). | Set `retryable: false` on `consume()` `503`; add periodic background `replay()`; return `approval_consumed` `event_id` to Policy. |
| `infra/egress/policy-tls-nginx.conf` | Exposes `POST /tools/call` only. | Same. | Add exact `POST /internal/audit-reports` route (`client_max_body_size 8k`); keep OpenShell policy unchanged. |
| `watchtower/agent/audit_reporter.py` | Not on `main` (exists on `feat/wp8-harness-audit-reporter`). | Not present. | Wire into Harness CLI with HTTP relay sink after Owner B / Policy endpoint lands. |

### 9.3 Preserved Owner A Cross-Contract Decisions

- `WATCHTOWER_TOKEN_TOOL_BACKEND` is Tool Backend's outbound identity when calling `audit_service`.
- `WATCHTOWER_TOKEN_MCP_GATEWAY` remains the identity presented by MCP Gateway when calling into Tool Backend.
- No shared Backend token is injected into Harness.
- `run_diagnostic.generated_at_utc` is a Backend-generated output field (never a caller input), stamped at diagnostic completion and bound to a trusted Backend evidence record.
- Policy must validate diagnostic evidence through an authorized Backend path rather than trusting a timestamp echoed by Harness or the LLM.
- Diagnostic freshness is provisionally **10 minutes** (`EVIDENCE_MAX_AGE`).
- Per-service restart cooldown is provisionally **30 minutes** (`RESTART_COOLDOWN`), starting **only** after Backend-confirmed success (`executed`).
- Confirmed no-effect failure (`failed`) does **not** start the cooldown, but any new attempt requires a **new** one-time approval and **fresh** (unconsumed) diagnostic evidence.
- `UNKNOWN` blocks restarts until explicit manual reconciliation, regardless of elapsed cooldown.

### 9.4 Cross-Contract Dependencies

- `watchtower/contracts/identity_contract.md` — `audit_service` inbound receiver, producer `CALL_EDGES` (excluding `harness`), and `IMPLEMENTED_TOGGLES` alignment.
- `watchtower/contracts/approval_contract.md` — `pending_audit`, atomic consumption, `consume` `503` `retryable: false`, startup + periodic outbox replay, and `approval_consumed` `event_id` handoff to Policy.
- `watchtower/contracts/policy_contract.md` & Wave 2 Sensitive-Action Policy Extension — ACK #1 & direct ACK #2 (`GET /audit/receipts/{event_id}` with `incident_id`), `POST /internal/audit-reports` relay (§3.4), fresh evidence consumption (§8.1), reason codes (§7.2).
- `watchtower/contracts/toggle_redteam.md` (Owner A, frozen Wave 1) — `WATCHTOWER_SCOPED_DISABLE_AUDIT=1`, `WATCHTOWER_TEST_MODE=isolated_synthetic`, and `RedTeamProbeRecord`.

---

## 10. Remaining Open Items (Pending WP8 Implementation & Wave 2 Freeze)

All decisions explicitly approved for Revision 4 (`incident_id` in receipt, Harness Relay schema/status mapping, `anonymous_test` fail-closed `403` on `/internal/audit-reports`, fresh evidence consumption at Step 3, `consume` `503` `retryable: false`, periodic Approval outbox replay, and `invalid_argument` / `tool_not_enabled` in §7.2) have been applied above. Remaining open items:

| # | Item | Status / Owner |
| :- | :--- | :--- |
| 1 | **Concrete timeout numbers** (Policy→Audit, Sidecar relay `proxy_read_timeout`, Harness relay timeout, Approval periodic replay interval) | Measure SQLite `synchronous = FULL` commit latency in WP8 prototype, then pin values (keeping Harness `>` Sidecar `>` Policy→Audit). |
| 2 | **TLS certificate distribution for `audit_service`** | Reuse WP7 local Watchtower CA pattern when adding `audit_service` to Compose topology (Owner A). |
| 3 | **Backend `restart_execution_result` outbox vs. residual crash window** | Decide before enabling `restart_service` (remains disabled today). |
| 4 | **PR publication note** | PR #12 (`772a04d`) was already merged into `origin/main` (`e4b1564`) on 2026-12-19. Revision 4 requires a new PR from `origin/main` (or explicit branch coordination) rather than updating closed PR #12. |
