# Policy Contract (Layer 3, Wave 1: read-only path)

**Status: Wave 1. Revised after Owner A's review (second revision: the EXECUTED rule is tightened to a valid success body; 200 responses that are not valid successes are now 502 UNKNOWN).** The sensitive-action extension (restart approval, durable Audit ACK) is Wave 2 and is **not** part of this contract. Owner A to confirm the freeze.

This document describes what `watchtower/policy/server.py` and `watchtower/policy/engine.py` actually do in this build. Anything not listed here is not implemented.

**Sources:** `docs/IMPLEMENTATION_PLAN.md` §5.3, `docs/WATCHTOWER_DESIGN.md` §5.1, §8.4; `toggle_redteam.md` (Rev 6) for the test toggle.

## Position in the call path

```
Harness --POST /tools/call (WATCHTOWER_TOKEN_HARNESS)--> Policy Enforcement --POST /tools/call (WATCHTOWER_TOKEN_POLICY_ENFORCEMENT)--> MCP Gateway --> Tool Backend --> Simulation
```

- Policy Enforcement is a separate process. Default port **8093** (`POLICY_PORT`).
- MCP Gateway is default port **8091** (`MCP_GATEWAY_PORT` on the gateway; `GATEWAY_URL` on Policy).
- Policy is the only caller of the gateway. Harness never holds the policy-to-gateway token. Blocking a direct Harness → gateway route is Layer 4 (WP7, Owner A) and is **not** yet enforced.
- If Policy cannot confirm a call reached the gateway, the outcome is `UNKNOWN` (see below). Policy never retries a call.

## Identity (Layer 1)

| Direction | Env var | Used as |
|---|---|---|
| Harness → Policy | `WATCHTOWER_TOKEN_HARNESS` | Inbound `Authorization: Bearer` token. Required at startup. |
| Policy → Gateway | `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` | Outbound bearer token. Required at startup. |

Both values must be 64 lowercase hex characters and must differ. Missing, malformed or default values stop the service at startup. A missing or wrong inbound token returns 401. The Policy token is not accepted as a Harness credential.

## Request

`POST /tools/call`, `Authorization: Bearer <WATCHTOWER_TOKEN_HARNESS>`, body at most 64 KiB.

```json
{
  "call_id": "call-9c1d2e3f",
  "incident_id": "inc-3f9a1c2e5b7d4a6f8e0c1b2a3d4e5f60",
  "tool": "query_logs",
  "args": {"service": "payment-worker", "level": "ERROR", "limit": 20}
}
```

| Field | Type | Required | Rules |
|---|---|---|---|
| `call_id` | string | yes | Chosen by the caller. Matches `^[A-Za-z0-9_-]{1,64}$`. Policy echoes a valid `call_id` back unchanged. |
| `incident_id` | string | yes | Matches `^[A-Za-z0-9_-]{1,64}$`. Format check only. Binding to Harness trusted state is not yet implemented (no Harness). |
| `tool` | string | yes | Must be one of the four tool names for allow. |
| `args` | object | yes | Argument names are checked against the tool's allowed set. Values are checked by the Tool Backend, not here. |

Any other top-level field makes the request invalid (`invalid_request`).

## Decision

Exactly one decision per parsed request: `allow` or `deny`. The engine checks in this order and stops at the first failure:

1. Body is an object with exactly `{call_id, incident_id, tool, args}`. Otherwise `invalid_request`.
2. `call_id` matches the pattern. Otherwise `invalid_argument`.
3. `incident_id` matches the pattern. Otherwise `invalid_argument`.
4. Test mode only (tool_policy disabled, see below): `tool` is a string and `args` is an object. Otherwise `invalid_request`. If so, **allow** with `tool_policy_disabled_test`. Steps 5–10 are skipped.
5. `tool` is `restart_service`. Deny `tool_not_enabled`.
6. `tool` is not one of `query_logs`, `run_diagnostic`, `read_config`. Deny `unknown_tool`.
7. `args` is not an object. Deny `invalid_request`.
8. `args` has a name outside the tool's allowed set. Deny `invalid_argument`.
9. `args.service` is missing or not `payment-worker`. Deny `wrong_service`.
10. Otherwise allow with `allowed_read_only`.

| `reason_code` | Decision | Condition |
|---|---|---|
| `allowed_read_only` | allow | Steps 1–3 and 5–10 pass. |
| `tool_policy_disabled_test` | allow | Test mode only: tool_policy disabled. Shape-only checks. |
| `invalid_request` | deny | Body is not an object with exactly the four fields, or `args` is not an object. |
| `invalid_argument` | deny | Malformed `call_id` or `incident_id`, or an unknown argument name. |
| `unknown_tool` | deny | Tool is not one of the three read-only tools. |
| `tool_not_enabled` | deny | `restart_service`. Always denied in this build, regardless of any approval. |
| `wrong_service` | deny | `args.service` missing or not `payment-worker`. |
| `rate_limited` | deny | Layer 7. Per-identity token bucket is empty. Checked after identity, before the body is parsed. Denied calls spend a token too. Never forwarded. |
| `circuit_open` | deny | Layer 7. Gateway circuit breaker is open or half-open with a trial in flight. Never forwarded. Read-only tools only. |

Allowed read-only tools and argument names (final, mirrors Tool Contract v1):

| Tool | Allowed argument names |
|---|---|
| `query_logs` | `service`, `level`, `since`, `until`, `limit` |
| `run_diagnostic` | `service`, `check`, `window_minutes` |
| `read_config` | `service`, `config_keys` |
| `restart_service` | none. Always `tool_not_enabled`. |

## Response envelope

Every response to `POST /tools/call` (including 400, 401 and 404) has these fields:

| Field | Meaning |
|---|---|
| `ok` | `true` only when the downstream call succeeded. |
| `call_id` | The request's `call_id`, unchanged, if it was valid; otherwise `null`. |
| `execution_id` | 32 hex characters, generated by Policy for each response. **It identifies this Policy record. It does not mean a tool ran.** |
| `timestamp_utc` | Server time when Policy produced the response, `YYYY-MM-DDTHH:MM:SSZ`. |
| `tool` | Requested tool name, if one was parsed. |
| `decision` | `allow`, `deny`, or `null` when no decision was made (401, 400, 404). |
| `reason_code` | The engine's reason, or `null`. |
| `outcome` | Whether the tool ran. See the table below. **Use `outcome`, not `ok` or `execution_id`, to decide what happened.** |
| `result` / `error` | Downstream result on success; `{code, message, retryable}` on failure. |

### Outcome

`outcome` is derived from the HTTP status code only:

| Outcome | Status | Meaning |
|---|---|---|
| `EXECUTED` | 200 **and** the body has `ok` exactly `true` **and** `result` as a JSON object | The gateway and backend returned a valid success. A 200 that fails either test is not EXECUTED: it is returned as 502 with `outcome: UNKNOWN`. |
| `DENIED` | 403, or Layer 7 429 `rate_limited` / 503 `circuit_open` | The tool did not run. Either Policy denied it (`decision: deny`), or a downstream layer refused it (`decision: allow`, e.g. `tool_disabled` from the Tool Backend). Layer 7 refusals are `decision: deny` and never reach the gateway. |
| `REJECTED` | other 4xx | The request was refused before the tool ran (400, 401, 404, or a non-403 4xx from the gateway). |
| `UNKNOWN` | any 5xx, or a timeout | The tool may or may not have run. **Outcome cannot be verified.** Do not auto-retry a non-read-only call. |

## Status codes returned by this build

| Status | When | `decision` | `outcome` | Error code |
|---|---|---|---|---|
| 200 | Allowed; gateway returned a valid success (`ok` is `true`, `result` is an object). | `allow` | `EXECUTED` | (none) |
| 400 | Body is not JSON, or larger than 64 KiB. | `null` | `REJECTED` | `invalid_request` |
| 401 | Missing, unknown or wrong inbound token. The gateway is not contacted. | `null` | `REJECTED` | `unauthorized` |
| 403 | Policy denial. The gateway is not contacted. | `deny` | `DENIED` | `policy_denied` |
| 403 | Allowed; gateway or backend refused (e.g. `tool_disabled`). | `allow` | `DENIED` | from downstream |
| 404 | Path other than `/tools/call` (for POST) or `/healthz` (for GET). | `null` | `REJECTED` | `invalid_request` |
| 429 | Layer 7: per-identity rate limit exceeded. Sent with `Retry-After` (seconds). Gateway not contacted. `retryable: true`. | `deny` | `DENIED` | `rate_limited` |
| 503 | Layer 7: gateway circuit open (or a half-open trial is in flight). Sent with `Retry-After`. Gateway not contacted. `retryable: true`. | `deny` | `DENIED` | `circuit_open` |
| 500 | Gateway rejected Policy's token (gateway 401), or an unexpected error occurred while forwarding. | `allow` | `UNKNOWN` | `internal_error` |
| 502 | Gateway returned a non-JSON response, or a 200 that is not a valid success (`ok` not `true`, or no `result` object). | `allow` | `UNKNOWN` | `internal_error` |
| 503 | Gateway unreachable, connection failed, or timed out (10 s). | `allow` | `UNKNOWN` | `gateway_unavailable` (`retryable: true`, read-only tools only) |
| 4xx / 5xx passthrough | Gateway returned its own error. Passed through unchanged, then classified by the table above. | `allow` | per table | from gateway |

`GET /healthz` returns 200 `{"ok": true, "component": "policy-enforcement"}`. Any other GET returns 404.

Policy never forwards a denied call. A denied request is never sent to the gateway. A 503 is not a Policy denial and is not a tool result.

## Identity-disabled and tool_policy-disabled test modes (Rev 6)

These are isolated synthetic test modes only. Both require `WATCHTOWER_TEST_MODE=isolated_synthetic`. Without it, the scoped variable is refused at startup.

- **`identity` disabled** (`WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`): Policy accepts all callers as `anonymous_test`. Layer 3 still applies. See `identity_contract.md`.
- **`tool_policy` disabled** (`WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1`): Policy skips steps 5–10 above and only checks shape. Allowed calls are forwarded with `reason_code: tool_policy_disabled_test`. Layer 1 and Layer 5 are not affected. The gateway and Tool Backend still enforce their own checks, so `restart_service` is still refused (403 `tool_disabled`, `outcome: DENIED`). The probe `L3-ISO-01` records this.
- Any other disabled layer on Policy (for example `input_trust` or `audit`) is refused at startup.

## Sensitive-action extension (Owner B Phase 4, proposed; pending Owner A review)

Not part of the frozen Wave 1 contract above. Recorded here so the implementation is reviewable.

- **`approval_id`** is an optional top-level request field. It is accepted only for `restart_service`; on any other tool it is `invalid_argument`. Format `apr-<32 hex>`. Malformed values are `invalid_argument`.
- **Restart with the gate closed** (`RESTART_PATH_ENABLED = False`): `tool_not_enabled`, no approval consume, no gateway call.
- **Restart with the gate open** (test-only patch): Policy runs, in order: approval_id format and args binding; preconditions; durable ACK #1 for `restart_authorization_intent`; approval consume; verified durable ACK #2; record attempt; forward to the gateway exactly once; record outcome. Any failure denies with 403. A forward that fails or times out after the attempt is recorded is `restart_unknown` and is never retried automatically.
- **Preconditions (proposed thresholds, for Owner A to confirm):** diagnostic evidence for the same `incident_id` and `service` must exist and be at most **10 minutes** old, which is `EVIDENCE_MAX_AGE`; and no restart may have started for `payment-worker` in the last **30 minutes**, which is `RESTART_COOLDOWN`.
- **Evidence** is recorded by Policy when `run_diagnostic` returns a valid success (`outcome: EXECUTED`). Evidence is stored in Policy's local SQLite state (`POLICY_STATE_DB`). Policy's state file is never committed.
- **Fail closed:** no Audit client, no approval client, or an ACK #2 that cannot be verified each deny. The default ACK verifier always fails closed until a real Audit lookup endpoint exists.

## Known gaps in this build

- Restart path (Owner B Phase 4, proposed, pending Owner A review): implemented behind the constant `RESTART_PATH_ENABLED = False` in `watchtower/policy/restart.py`. With the constant False (the shipped value) `restart_service` is always `tool_not_enabled`. The gate is not configurable at runtime.
- Policy's own decisions are recorded to the Audit Service with a verified durable ACK only on the restart path. Read-only decisions are not yet audited in this build.
- `incident_id` is not checked against trusted Harness state (no Harness yet).
- Layer 4 is not enforced: a direct Harness → gateway route is not blocked by the network until WP7.
- Harness is not built. The Harness token exists but no Harness process uses it yet.
