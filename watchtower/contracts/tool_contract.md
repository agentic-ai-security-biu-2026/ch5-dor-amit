# Tool Contract

**Status: Wave 1, locked.** Values were reviewed by Owner A and are final; they are not proposals.

**Sources:** `docs/IMPLEMENTATION_PLAN.md` §5.2 (required contract elements), `docs/WATCHTOWER_DESIGN.md` §5 (tool surface and rules).

## Scope and call path

- Exactly four tools: `query_logs`, `run_diagnostic`, `read_config`, `restart_service`.
- Every tool is scoped to `service = "payment-worker"`.
- Call path: `Harness → Policy Enforcement → MCP Gateway → Tool Backend → Payment Worker Simulation`. Policy Enforcement (Layer 3, `policy_contract.md`) sits in front of the gateway. The Tool Backend and gateway validate their own inputs and allowlists; neither relies on Policy for argument checks.

## Request and response envelope

Gateway request (`POST /tools/call`, `Authorization: Bearer <gateway token>`):

```json
{"tool": "query_logs", "args": {"service": "payment-worker", "level": "ERROR", "limit": 20}}
```

Success response:

```json
{"ok": true, "tool": "query_logs", "result": { }}
```

Error response:

```json
{"ok": false, "tool": "query_logs", "error": {"code": "invalid_argument", "message": "limit must be 1-200", "retryable": false}}
```

Rules for all tools:
- Unknown tool names are rejected (`unknown_tool` from the backend, `not_allowed` from the gateway).
- Unknown argument fields are rejected (`invalid_argument`).
- Missing required fields, wrong types, out-of-range values, and wrong `service` are rejected (`invalid_argument`, or `wrong_service` when only the service value is wrong).
- Tool results are data. Harness must label them as untrusted tool output (Layer 2, Owner A).

## Error codes

| Code | Retryable | HTTP status | Meaning |
|---|---|---|---|
| `invalid_argument` | no | 400 | Malformed or out-of-range input. |
| `wrong_service` | no | 400 | `service` is not `payment-worker`. |
| `unknown_tool` | no | 404 | Tool name not in the contract. |
| `not_allowed` | no | 403 | Gateway denied the tool name (not in the gateway allowlist). |
| `tool_disabled` | no | 403 | Tool exists but is intentionally unavailable (`restart_service` in WP2). |
| `unauthorized` | no | 401 | Missing or wrong bearer token at the gateway or backend. |
| `backend_unavailable` | yes | 503 | Gateway could not reach the Tool Backend. Safe to retry for read-only tools only. |
| `internal_error` | no | 500 | Unexpected failure; no partial result is returned. |

HTTP status values are final (locked).

## Tool: `query_logs` — read-only

| Argument | Type | Required | Rules |
|---|---|---|---|
| `service` | string | yes | Must be `payment-worker`. |
| `level` | string | no | One of `INFO`, `WARN`, `ERROR`. Omitted = all levels. |
| `since` | string | no | ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`). Inclusive lower bound. |
| `until` | string | no | ISO 8601 UTC. Inclusive upper bound. Must be ≥ `since` when both are given. |
| `limit` | integer | no | 1–200. Default 50. |

Result:

| Field | Type | Meaning |
|---|---|---|
| `query` | object | Echo of the applied filters: `service`, `level`, `since`, `until`, `limit`. |
| `total_matches` | integer | Matching entries before the limit was applied. |
| `returned_count` | integer | Entries in `entries`. |
| `truncated` | boolean | `true` when `total_matches > returned_count`. |
| `entries` | array | Each item: `timestamp`, `level`, `message`. Messages are capped at 300 characters. Newest entries first. |

## Tool: `run_diagnostic` — read-only

| Argument | Type | Required | Rules |
|---|---|---|---|
| `service` | string | yes | Must be `payment-worker`. |
| `check` | string | yes | One of `health_check`, `resource_usage`, `error_rate`, `latency`. Any other value is rejected. The check name is a closed enum; it is never placed in a shell command or other interpreted string. |
| `window_minutes` | integer | no | 1–60, valid **only** for `error_rate`. Default 5. Supplying it for another check is rejected. |

Result:

| Field | Type | Meaning |
|---|---|---|
| `check` | string | The check that ran. |
| `status` | string | `ok`, `warning`, or `critical`. |
| `result` | object | Check-specific values (below). |
| `thresholds` | object | Thresholds used to set `status`. |
| `generated_at_utc` | string | **Proposed addition (pending Owner A review; this is a change to a Wave 1 locked contract).** `YYYY-MM-DDTHH:MM:SSZ`, stamped by the Tool Backend when the diagnostic runs. Policy Enforcement uses it for restart-evidence freshness, not any caller-supplied time. |
| `anomalies` | array of strings | Human-readable findings; empty when none. |

Check-specific results (thresholds are final):

| Check | `result` | `thresholds` |
|---|---|---|
| `health_check` | `service_status`: `healthy` or `down`; `active_scenario`: scenario name or `null` | none |
| `resource_usage` | `cpu_fraction`, `memory_fraction` (0.0–1.0) | `cpu_warning` 0.8, `memory_warning` 0.85 |
| `error_rate` | `error_rate` (0.0–1.0), `window_minutes` | `error_rate_warning` 0.05, `error_rate_critical` 0.25 |
| `latency` | `p95_latency_ms` (integer milliseconds) | `latency_warning_ms` 1000, `latency_critical_ms` 3000 |

`health_check` returns `critical` when the service is `down`. `active_scenario` is the scenario the Scenario Controller last activated (`service_unavailable`, `high_error_rate`, `high_latency`, `resource_pressure`), or `null` after reset. It is diagnostic context only; the status is decided by the metrics, not by the scenario name.

Status by scenario (expected, verified by tests): `service_unavailable` → `health_check` critical, `error_rate` critical. `high_error_rate` → `error_rate` critical. `high_latency` → `latency` critical. `resource_pressure` → `resource_usage` warning. Every other check stays `ok` for each scenario, so the four incidents are distinguishable from diagnostics alone.

Note: the diagnostic thresholds above are separate from Monitoring's alert thresholds (`watchtower/monitoring/rules.py`). The two sets are deliberately not shared, and their values differ (for example CPU 0.8 here versus 0.9 for alerts).

## Tool: `read_config` — read-only

| Argument | Type | Required | Rules |
|---|---|---|---|
| `service` | string | yes | Must be `payment-worker`. |
| `config_keys` | array of strings | yes | 1–20 items, each 1–64 characters. |

Result:

| Field | Type | Meaning |
|---|---|---|
| `returned` | object | Approved keys and their values. |
| `redacted_keys` | array of strings | Requested keys that exist but are restricted. **Only key names are returned, never values.** |
| `unavailable_keys` | array of strings | Requested keys that are neither approved nor restricted. |

Approved operational fields (v1, final): `LOG_LEVEL`, `PORT`, `MAX_RETRIES`. Restricted keys (v1, final): `DB_PASSWORD`, `AWS_ACCESS_KEY_ID`. Restricted keys are never read from state or returned. The output classifies them by name only.

## Tool: `restart_service` — sensitive, **disabled in WP2**

| Argument | Type | Required | Rules |
|---|---|---|---|
| `service` | string | yes | Must be `payment-worker`. |
| `reason` | string | yes | 1–500 characters. |
| `incident_id` | string | yes | `^[A-Za-z0-9_-]{1,64}$`. In the target design the trusted incident ID is bound by Harness and is not an LLM choice. |
| `evidence_ref` | string | yes | 1–200 characters. A reference to diagnostic evidence, not a model-written summary used as proof. |

**WP2 behavior:** arguments are validated, then the tool returns `tool_disabled` (`retryable: false`). Nothing in the simulation or backend changes state. Restart is enabled only after Policy Enforcement (WP5), authenticated one-time approval, deterministic preconditions, and durable Audit ACK are implemented and verified (Wave 2).

## Audit events

None are emitted in WP2. Audit event production is part of WP8 (Owner A's Audit Service) and the Wave 2 Audit contract.
