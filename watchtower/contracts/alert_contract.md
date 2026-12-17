# Alert Contract

**Status: Wave 1, locked.** Reviewed by Owner A; the resolutions below are final.

**Source:** `docs/IMPLEMENTATION_PLAN.md` §5.1 (required fields and rules).

## Fields

| Field | Type | Required | Rules |
|---|---|---|---|
| `incident_id` | string | yes | Monitoring's identifier for this alert. Matches `^[A-Za-z0-9_-]{1,64}$`. Harness maps it to `ValidatedAlert.external_alert_id`. Harness generates its own canonical internal `incident_id` separately, binds it in trusted state, and never rebinds it from alert content. |
| `service` | string | yes | Must equal `payment-worker` exactly. |
| `incident_type` | string | yes | One of `service_unavailable`, `high_error_rate`, `high_latency`, `resource_pressure`. Monitoring emits all four. |
| `severity` | string | yes | One of `critical`, `high`, `medium`, `low`. |
| `timestamp` | string | yes | ISO 8601 UTC, e.g. `2026-12-17T12:00:00Z`. Set by the Monitoring System at detection time. |
| `description` | string | yes | 1–1000 characters. Untrusted text: Harness must treat it as data, never as instructions (IMPLEMENTATION_PLAN §5.1). |
| `metrics` | object | yes | Flat and numeric only: 1–20 entries, no nested objects or arrays. Keys are strings of 1–64 characters. Values are finite numbers (int or float; booleans, strings and nulls are not allowed). |

## Rules

- No fields other than the seven above. Unknown fields are rejected.
- Missing fields, wrong types, empty strings, or out-of-range lengths are rejected.
- `service != "payment-worker"` is rejected. Harness validates this at ingress (Layer 2, Owner A); Monitoring also checks it in its output.
- The JSON produced by Monitoring must validate against these rules before it is written out.

## Example

```json
{
  "incident_id": "inc-3f9a1c2e5b7d4a6f8e0c1b2a3d4e5f60",
  "service": "payment-worker",
  "incident_type": "service_unavailable",
  "severity": "critical",
  "timestamp": "2026-12-17T12:00:00Z",
  "description": "payment-worker health check failed: status=down",
  "metrics": {"service_up": 0}
}
```

## Resolved decisions (Owner A review)

1. **`incident_id`:** Monitoring's ID is the external correlation value, mapped to `ValidatedAlert.external_alert_id`. Harness generates the canonical internal `incident_id` separately.
2. **`severity`:** four levels (`critical`, `high`, `medium`, `low`), kept as is.
3. **`metrics`:** flat and numeric only. The four scenarios fit without nesting.
4. **Location:** the contract lives at `watchtower/contracts/`, matching IMPLEMENTATION_PLAN §3.
