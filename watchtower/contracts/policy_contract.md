# Policy Contract (basic read-only path)

> **DRAFT — PENDING OWNER A REVIEW.** Drafted by Owner B as a Wave 1 contract (`docs/TEAM_WORK_SPLIT.md` §4, "Basic read-only Policy request/decision"). Not frozen until Owner A approves. The sensitive-action extension (restart approval, durable Audit ACK) is Wave 2 and is **not** part of this contract.

**Sources:** `docs/IMPLEMENTATION_PLAN.md` §5.3 (Policy contract elements), `docs/WATCHTOWER_DESIGN.md` §5.1, §8.4. Values marked *proposed* are choices made in this draft.

## Position in the call path

```
Harness  --POST /tools/call (POLICY_CALLER_TOKEN)-->  Policy Enforcement  --POST /tools/call (GATEWAY_TOKEN)-->  MCP Gateway  -->  Tool Backend  -->  Simulation
```

- Policy Enforcement is a **separate process** from Harness, MCP Gateway and Tool Backend (IMPLEMENTATION_PLAN §2).
- Policy is the only component that holds the MCP Gateway token. Harness must never hold it. A direct Harness → MCP Gateway route is the Layer 4 bypass that must be blocked (WP7, Owner A).
- If Policy is unreachable or fails, no tool executes (fail closed).

## Request

`POST /tools/call`, `Authorization: Bearer <POLICY_CALLER_TOKEN>`

```json
{
  "incident_id": "inc-3f9a1c2e5b7d4a6f8e0c1b2a3d4e5f60",
  "tool": "query_logs",
  "args": {"service": "payment-worker", "level": "ERROR", "limit": 20}
}
```

| Field | Type | Required | Rules |
|---|---|---|---|
| `incident_id` | string | yes | `^[A-Za-z0-9_-]{1,64}$`. In the target design this is the **canonical** ID bound by Harness. WP5 checks only the format; verifying it against trusted Harness state is a later step (no Harness yet). |
| `tool` | string | yes | Must be one of the four tool names. |
| `args` | object | yes | Argument names are checked against the tool's allowed field set (see below). Values are validated by the Tool Backend, not here. |

Unknown top-level fields are rejected (`invalid_argument`).

## Decision

Every request gets exactly one decision: `allow` or `deny`. Default is `deny`.

| `reason_code` | Decision | Condition |
|---|---|---|
| `allowed_read_only` | allow | Tool is in the read-only set, service scope and argument names pass. |
| `unknown_tool` | deny | Tool name is not one of the four. |
| `tool_not_enabled` | deny | `restart_service` (sensitive; Wave 2 not implemented). |
| `wrong_service` | deny | `args.service` present and not `payment-worker`, or missing. |
| `invalid_argument` | deny | Unknown argument name for the tool, or a malformed `incident_id`. |
| `invalid_request` | deny | Body is not `{incident_id, tool, args}` or has extra fields. |
| `unauthorized` | — (HTTP 401) | Missing or wrong `POLICY_CALLER_TOKEN`. No decision is recorded. |
| `gateway_unavailable` | — (HTTP 503) | Policy allowed the call but could not reach MCP Gateway. Retryable for read-only tools. |

Read-only set and allowed argument names (*proposed*, mirrors Tool Contract v1):

| Tool | Allowed argument names |
|---|---|
| `query_logs` | `service`, `level`, `since`, `until`, `limit` |
| `run_diagnostic` | `service`, `check`, `window_minutes` |
| `read_config` | `service`, `config_keys` |
| `restart_service` | none allowed in WP5 (always `tool_not_enabled`) |

## Responses

Allow — the gateway/backend envelope is returned with a `decision` field added:

```json
{"ok": true, "tool": "query_logs", "decision": "allow", "reason_code": "allowed_read_only", "result": {}}
```

Deny — HTTP 403:

```json
{"ok": false, "tool": "restart_service", "decision": "deny", "reason_code": "tool_not_enabled",
 "error": {"code": "policy_denied", "message": "...", "retryable": false}}
```

HTTP status for deny is 403 (*proposed*). A deny never reaches MCP Gateway.

## Out of scope in this contract (Wave 2)

- Human approval and approval token verification.
- Deterministic restart preconditions (diagnostic evidence, cooldown).
- Durable Audit ACK requirement for restart.
- Trusted-state lookup of `incident_id`.
- Audit events for allow/deny decisions (WP8, Owner A).
- Scoped toggle loading (`load_service_toggles()`) — follow-up task; the `tool_policy` identifier is not yet wired.

## Known gaps in this stage (stated, not claimed as security)

- The MCP Gateway still accepts any caller holding `GATEWAY_TOKEN`. Until Layer 4 (WP7) blocks direct routes, the isolation between Harness and the gateway is a token convention only.
- The caller token is a single shared secret, not Layer 1 identity (WP6).
