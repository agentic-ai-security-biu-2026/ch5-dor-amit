# Identity / Credential Contract (Layer 1, MVP)

> **DRAFT — PENDING OWNER A REVIEW.** Drafted by Owner B (`docs/TEAM_WORK_SPLIT.md` §4, Wave 2 Identity / Credential Contract). Owner A's review applies to the call graph, the token convention, and the `audit_service` integration. Not frozen until Owner A approves.

**Sources:** `docs/IMPLEMENTATION_PLAN.md` §5.7 (identity inventory and rules), `docs/WATCHTOWER_DESIGN.md` §5.1 (tool-call path), §8.2 (identity design), `watchtower/contracts/toggle_redteam` Rev 6 (identity-disabled semantics, scoped toggles).

## What Layer 1 answers

Layer 1 answers **who is calling** at a protected service boundary. It does not decide whether the call is allowed. That is Layer 3 (Policy Enforcement). A valid identity alone does not authorize a tool call.

## Named identities

| Identity | Kind | Token env var | Calls (receiver) | Status in WP6 |
|---|---|---|---|---|
| `harness` | service | `WATCHTOWER_TOKEN_HARNESS` | `policy_enforcement` | Token defined; Harness not yet built |
| `policy_enforcement` | service | `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` | `mcp_gateway` | Implemented |
| `mcp_gateway` | service | `WATCHTOWER_TOKEN_MCP_GATEWAY` | `tool_backend` | Implemented |
| `tool_backend` | service | `WATCHTOWER_TOKEN_TOOL_BACKEND` | `audit_service` (outbound, Phase 1) | Inbound from `mcp_gateway`; own outbound token for Audit events |
| `oncall_engineer` | simulated human (lab only) | `WATCHTOWER_TOKEN_ONCALL_ENGINEER` | `approval_interface` | Token defined; Approval service is Wave 2 / later WP |
| `approval_interface` | service | `WATCHTOWER_TOKEN_APPROVAL_INTERFACE` | `audit_service` | Implemented; standalone, not yet called by Policy. Audit ACK client, interim (see approval_contract.md §9) |
| `monitoring_system` | local component | none | — | Not a network caller in the MVP (Rev 6: local direct invocation, not a Layer 1 boundary) |
| `scenario_controller` | local CLI | none | — | Not a network caller |
| `audit_service` | service (Owner A) | owned by Owner A | writer endpoints | Owner A integrates the shared identity logic inside `watchtower/audit/` (agreed option a) |

**Allowed call edges:** `harness → policy_enforcement`, `policy_enforcement → mcp_gateway`, `policy_enforcement → approval_interface`, `policy_enforcement → audit_service`, `mcp_gateway → tool_backend`, `mcp_gateway → audit_service`, `tool_backend → audit_service`, `approval_interface → audit_service`, `oncall_engineer → approval_interface`. Any other caller is rejected at the receiver.

`harness → audit_service` is **not** an edge yet (audit contract §3.2 lists harness events; open item for Owner A/B). `anonymous_test` is never a configured identity (no token, no edge); it exists only as the identity-disabled test result at a receiver.

## Token scope (WATCHTOWER_TOKEN_TOOL_BACKEND and WATCHTOWER_TOKEN_MCP_GATEWAY)

A token identifies its **own** caller at the receiver that accepts it. The two tokens below are easy to confuse, so the scope is stated exactly. Source of truth: `TOKEN_ENV`, `CALL_EDGES` and the per-receiver tables in `watchtower/identity/registry.py`. Test: `tests/unit/test_identity.py::TokenScopeTests`.

- `WATCHTOWER_TOKEN_MCP_GATEWAY` is the **only** token `tool_backend` accepts. MCP Gateway is the sole authorized caller of Tool Backend. No other service, including Harness, Policy Enforcement and `audit_service`, may present it to Tool Backend.
- `WATCHTOWER_TOKEN_TOOL_BACKEND` is **Tool Backend's own outbound token**, used only by `tool_backend` to call `audit_service`. It is accepted only by the `audit_service` receiver. It never authorizes a call **to** `tool_backend`. It is not presented or accepted by Harness, Policy Enforcement, MCP Gateway or Approval Interface.

Correction to the wording proposed in review: `WATCHTOWER_TOKEN_TOOL_BACKEND` is not the token that scopes MCP Gateway as the caller. That role belongs to `WATCHTOWER_TOKEN_MCP_GATEWAY`, as the table below shows.

Exact mapping (`CALL_EDGES`: caller → receivers):

| Caller identity | Token env var (presented by caller) | Receivers it may call (`CALL_EDGES`) |
|---|---|---|
| `harness` | `WATCHTOWER_TOKEN_HARNESS` | `policy_enforcement` |
| `policy_enforcement` | `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` | `mcp_gateway`, `approval_interface`, `audit_service` |
| `mcp_gateway` | `WATCHTOWER_TOKEN_MCP_GATEWAY` | `tool_backend`, `audit_service` |
| `tool_backend` | `WATCHTOWER_TOKEN_TOOL_BACKEND` | `audit_service` |
| `oncall_engineer` | `WATCHTOWER_TOKEN_ONCALL_ENGINEER` | `approval_interface` |
| `approval_interface` | `WATCHTOWER_TOKEN_APPROVAL_INTERFACE` | `audit_service` |

Resulting inbound acceptance (`TOKEN_ENV` value → receiver that accepts it):

- `WATCHTOWER_TOKEN_MCP_GATEWAY` → `tool_backend`, `audit_service`
- `WATCHTOWER_TOKEN_TOOL_BACKEND` → `audit_service` only
- `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` → `mcp_gateway`, `approval_interface`, `audit_service`
- `WATCHTOWER_TOKEN_HARNESS` → `policy_enforcement`
- `WATCHTOWER_TOKEN_ONCALL_ENGINEER` → `approval_interface`
- `WATCHTOWER_TOKEN_APPROVAL_INTERFACE` → `audit_service`

`harness → audit_service` is not an edge, so `WATCHTOWER_TOKEN_HARNESS` is not accepted by `audit_service`. Adding that edge is an open item (Audit contract review).

## Token format and convention

- Token = `secrets.token_hex(32)`: **64 lowercase hexadecimal characters**, one per identity.
- Each identity has its **own** token. Tokens must be pairwise distinct; a duplicate across identities is a configuration error.
- A token is never shared between identities, never reused across environments, and never committed. Real values live in the local `.env` (gitignored). `.env.example` contains empty placeholders only.
- Generate with `python -m watchtower.identity generate` (prints `NAME=value` lines for the operator to place in `.env`).
- A token that matches the public lab default or is not 64 hex characters is a configuration error at startup.

## Transport

Unchanged from WP2/WP5: `Authorization: Bearer <token>`. Only the lookup changes.

## Receiver behaviour (each protected service)

1. At startup, build a **lookup table** `token → identity` containing only the callers allowed to call that service. A missing token for an allowed caller is a startup error.
2. On each request, resolve the presented bearer token against the table with a constant-time comparison.
3. Unknown, missing, or malformed token → `401 unauthorized`. The request is not processed.
4. Known token from an identity not allowed to call this service → `401 unauthorized` (identity is valid but not permitted to call this receiver; not a Layer 3 decision).
5. Known and allowed → the resolved identity name is attached to the request and written to the structured request log (`event`, `service`, `identity`, `path`, `outcome`). This is operational logging, **not** the Layer 5 audit trail.

Per-receiver lookup tables (WP6):

| Receiver | Accepts from |
|---|---|
| `policy_enforcement` | `harness` |
| `mcp_gateway` | `policy_enforcement` |
| `tool_backend` | `mcp_gateway` |
| `approval_interface` | `oncall_engineer` (`POST /approvals`), `policy_enforcement` (`/check`, `/consume`) |
| `audit_service` | `approval_interface`, `policy_enforcement`, `mcp_gateway`, `tool_backend` (edges added in Phase 1; Owner A enforces the per-caller event-type allowlist, audit contract §3.3) |

## Identity-disabled test mode (Rev 6)

- Enabled only by the operator/test runner through the scoped toggle `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`, which requires `WATCHTOWER_TEST_MODE=isolated_synthetic`. Raw `DISABLE_LAYERS` is never read by services and its key must be absent from service environments.
- When disabled, the receiver bypasses **only its own Layer 1 check**. The request is treated as anonymous test traffic with the identity `anonymous_test`. No authenticated identity, role, or permission is fabricated.
- Layers 2–5 remain active. Policy still decides, the gateway allowlist still applies, and the backend still validates input.
- Toggle parsing uses Owner A's `watchtower/contracts/toggle_redteam.py` (`load_service_toggles`). Nothing is re-implemented here.
- This build implements the identity toggle (all services in scope) and the `tool_policy` toggle (`policy_enforcement` only, isolated test mode, see `policy_contract.md`). A service that starts with any other disabled layer refuses to start, so a disabled layer is never silently ignored.
- Disabled identity is logged as `identity=anonymous_test`, so the probe record cannot be mistaken for an authenticated call.

## Scope and gaps (stated, not claimed as security)

- Tokens are per-caller shared secrets. They are Layer 1 for the MVP, not a production identity system. No rotation, revocation, or expiry is implemented in WP6.
- All tokens currently come from one environment. Least-privilege per service (each service receives only the tokens it needs) is a Compose/operator task for Owner A's topology and is not enforced by this code.
- `approval_interface` and the On-call authentication flow are Wave 2 / Human Approval work.
- `audit_service` identity behaviour is Owner A's to integrate with this shared logic.
