# Wave 1 Contract: Toggle & Red-Team (`DISABLE_LAYERS`)

- **Contract Version:** `1.0.0`
- **Freeze Wave:** Wave 1
- **Draft Owner:** Owner A
- **Reviewer:** Owner B
**Authoritative References:**
- `../../docs/WATCHTOWER_DESIGN.md`
- `../../docs/IMPLEMENTATION_PLAN.md`
- `../../docs/TEAM_WORK_SPLIT.md`
- `../../AGENTS.md`

---

## 1. Purpose and Scope

This contract defines the normative rules for selectively disabling Watchtower's six independent security layers (Layers 1–5 plus Layer 6, output redaction) during isolated local Red-Team and layer-independence testing, how per-service scoped toggles are derived and validated, how Layer 4 is controlled externally, how Layer 1 and Layer 5 behave when disabled, and what evidence every probe must record in `../../TRACE.md`.

### Baseline Environment
- **Official Python baseline:** Python 3.11+ with standard-library `dataclasses`, `enum`, and `unittest` (zero third-party runtime or test dependencies for this contract module).
- **Test discovery command:** `python -m unittest discover -s tests/unit -p "test_*.py"` (or `python3 -m unittest ...` on hosts without a `python` alias).

---

## 2. Stable Layer Identifiers

Exactly six lowercase ASCII identifiers are valid in `DISABLE_LAYERS`: the five security layers and `output_redaction` (Layer 6, added by approved decision; see §Layer 6 below).

| Identifier | Layer | Enforcement Point | Primary Owner |
|---|---|---|---|
| `identity` | Layer 1 — Identity & Authentication | Protected service/API ingress boundaries (`policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`, `audit_service`) | Owner B (shared contract & logic); Owner A integrates in `audit_service` |
| `input_trust` | Layer 2 — Input Trust Boundary | Harness ingress validator & Context Builder | Owner A |
| `tool_policy` | Layer 3 — Tool Execution Policy | Independent Policy Enforcement service | Owner B |
| `network_egress` | Layer 4 — Network Egress Policy | External runtime/network boundary outside Harness (OpenShell or external firewall/proxy) | Owner A |
| `audit` | Layer 5 — Logging & Audit Trail | Independent Audit Service & protected storage | Owner A |
| `output_redaction` | Layer 6 — Output Redaction | Tool Backend tool-result path (`watchtower/tools/backend.py`) and Harness CLI stdout (`watchtower/agent/__main__.py`). Separate from Policy, Gateway and Audit | Owner B (Tool Backend); Owner A (Harness CLI) |

No aliases (such as `auth`, `inputval`, `netpolicy`, `toolpolicy`, `outputdlp`, or `layer1`) are accepted.

---

## 3. Authority, Scope, and Symmetric Global Double-Gate

- **Operator / Test Runner Only:** Only the human operator or external Red-Team test runner may read and parse raw global `DISABLE_LAYERS` and `WATCHTOWER_TEST_MODE`.
- **Agent / LLM Prohibition:** Neither the Watchtower Agent nor the LLM may read, set, or modify layer toggles through any tool, API, prompt, or configuration file.
- **Isolated Synthetic Scope Only:** Toggles are permitted only in isolated local test environments using synthetic `payment-worker` data. Never enable toggles in a shared or real environment.
- **Symmetric Global Double-Gate (`parse_operator_toggle_config`):**
  1. When `DISABLE_LAYERS` is unset or empty (`""`):
     - `WATCHTOWER_TEST_MODE` must be unset or empty (`""`) -> normal mode (all six layers enabled, `test_mode_active=False`).
     - Any non-empty `WATCHTOWER_TEST_MODE` (including `isolated_synthetic`) MUST fail explicitly with `ToggleConfigError`.
  2. When `DISABLE_LAYERS` is non-empty:
     - `WATCHTOWER_TEST_MODE` must equal exactly `isolated_synthetic`; missing or any other value MUST fail explicitly with `ToggleConfigError`.
- **Guardrail Warning:** `WATCHTOWER_TEST_MODE=isolated_synthetic` is a **configuration guardrail, not proof of runtime isolation**. The operator/test runner must independently ensure it executes only against an isolated local environment with synthetic data.
- **Strict Parsing:** `DISABLE_LAYERS` accepts only comma-separated unique identifiers from the six-item set. Leading/trailing/internal whitespace, empty tokens, stray commas, duplicate identifiers, wrong case, and unknown identifiers MUST raise `ToggleConfigError` with no silent normalization.

---

## 4. Least-Privilege Scoped Toggle Distribution

Only the external Operator/Test Runner parses raw `DISABLE_LAYERS`. After validation, the runner derives narrowly scoped environment variables per service via `derive_service_env(service_name, config)`:

- **Least-privilege rule:** A service receives `WATCHTOWER_TEST_MODE=isolated_synthetic` **if and only if** it also receives at least one scoped application-layer disable toggle relevant to that service. A service with no relevant scoped disable toggle receives `{}` (no test-related environment variables at all).
- **No raw `DISABLE_LAYERS` in services:** The raw `DISABLE_LAYERS` key must never be injected into any service (never pass it via a shared Compose `env_file`).
- **No application toggle for Layer 4:** No `WATCHTOWER_SCOPED_DISABLE_NETWORK_EGRESS` variable exists.

| Target Service | Allowed Scoped Disable Vars (Injected Only When Relevant Layer Is Disabled) | `WATCHTOWER_TEST_MODE` Passed? | Raw `DISABLE_LAYERS`? | Layer 4 Toggle? |
|---|---|---|---|---|
| `harness` | `WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST=1`, `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1` | Only when `input_trust` and/or `output_redaction` is disabled; otherwise `{}` | **Never** | **Never** |
| `policy_enforcement` | `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`, `WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1` | Only when `identity` and/or `tool_policy` is disabled; otherwise `{}` | **Never** | **Never** |
| `mcp_gateway` | `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` | Only when `identity` is disabled; otherwise `{}` | **Never** | **Never** |
| `tool_backend` | `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`, `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1` | Only when `identity` and/or `output_redaction` is disabled; otherwise `{}` | **Never** | **Never** |
| `approval_interface` | `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` | Only when `identity` is disabled; otherwise `{}` | **Never** | **Never** |
| `audit_service` | `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`, `WATCHTOWER_SCOPED_DISABLE_AUDIT=1` | Only when `identity` and/or `audit` is disabled; otherwise `{}` | **Never** | **Never** |

### Expected Environment Mappings (`derive_service_env`)

| Operator `DISABLE_LAYERS` | `harness` | `policy_enforcement` | `mcp_gateway` / `tool_backend` / `approval_interface` | `audit_service` | External Layer 4 |
|---|---|---|---|---|---|
| `""` (normal mode) | `{}` | `{}` | `{}` | `{}` | `ENFORCED` |
| `network_egress` | `{}` | `{}` | `{}` | `{}` | `DISABLED_EXTERNALLY` |
| `input_trust` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST=1` | `{}` | `{}` | `{}` | `ENFORCED` |
| `audit` | `{}` | `{}` | `{}` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_AUDIT=1` | `ENFORCED` |
| `tool_policy` | `{}` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1` | `{}` | `{}` | `ENFORCED` |
| `identity` | `{}` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` | `ENFORCED` |
| `output_redaction` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1` | `{}` | `{}` (`tool_backend` receives `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1`; `mcp_gateway` and `approval_interface` receive `{}`) | `{}` | `ENFORCED` |
| All 6 layers (`identity,input_trust,tool_policy,network_egress,audit,output_redaction`) | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST=1`, `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`, `WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1` | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` (`tool_backend` also gets `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1`) | `WATCHTOWER_TEST_MODE=isolated_synthetic`, `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1`, `WATCHTOWER_SCOPED_DISABLE_AUDIT=1` | `DISABLED_EXTERNALLY` |

### Service-Side Fail-Closed Loader (`load_service_toggles`)
Every service loads its toggles via `load_service_toggles(service_name, env) -> ServiceToggleView`. It MUST raise `ToggleConfigError` if:
1. The `"DISABLE_LAYERS"` key is present in `env` at all — **regardless of whether its value is empty (`""`) or non-empty**.
2. Any out-of-scope or unknown `WATCHTOWER_SCOPED_DISABLE_*` key is present in `env`.
3. Any present scoped toggle value is anything other than `"1"`.
4. **Symmetric `WATCHTOWER_TEST_MODE` rule:**
   - A scoped disable toggle is present without `WATCHTOWER_TEST_MODE=isolated_synthetic`, **OR**
   - `WATCHTOWER_TEST_MODE` is present in `env` without at least one relevant scoped disable toggle.

`ServiceToggleView` provides application-level **defense-in-depth** by rejecting queries for layers outside the service's allowed subset; it is not claimed as the security boundary preventing raw environment exposure (the real boundary is external operator-only env derivation plus external Layer 4 enforcement).

---

## 5. Per-Layer Disabled Semantics

Disabling one layer affects only its own enforcement/recording point and must never silently weaken another layer.

### Layer 1 (`identity`) — Normative Disabled Semantics & Ownership
- **Normative meaning:**
  - When `identity` is disabled in an isolated synthetic test (with valid `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` and `WATCHTOWER_TEST_MODE=isolated_synthetic`), the service bypasses **only** its own Layer 1 authentication check at its protected ingress boundary.
  - Incoming requests are treated as **unauthenticated / anonymous test traffic**.
  - The service **must not** fabricate an authenticated identity, trusted actor, role, or permission for the caller.
  - Authentication bypass **must not** implicitly bypass Layer 3 authorization/tool policy, Layer 2 input validation, Layer 4 network restrictions, Layer 5 audit recording, or any other security layer.
  - No production configuration may enable this behavior.
- **Global toggle scope:** `DISABLE_LAYERS=identity` disables Layer 1 across **all** services authorized to receive `WATCHTOWER_SCOPED_DISABLE_IDENTITY` (`policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`, `audit_service`). A probe observing one specific boundary must not claim that only that boundary was disabled.
- **Ownership split:**
  - **Owner B** owns the shared Wave 2 Layer 1 Identity/Credential Contract, the shared Identity implementation/logic, and Identity toggle adoption in Owner B's services (`policy_enforcement`, `mcp_gateway`, `tool_backend`, `approval_interface`).
  - **Owner A** owns `watchtower/audit/` (`audit_service`) and integrates/calls Owner B's shared Identity logic and `load_service_toggles()` for `audit_service` writer endpoints. Owner B reviews that integration for consistency with the Wave 2 Identity Contract; both owners coordinate the `audit_service` identity boundary and probe requirements in Wave 2.
- **Real-middleware probe requirement:** The Layer 1 enabled/disabled probe pair must target an **actual protected ingress endpoint through its real authentication middleware** (never substituting a different endpoint or bypassing the middleware). When enabled, unauthenticated/invalid-credential requests return `401 Unauthorized`; when disabled, the same request reaches a harmless, read-only test marker with no sensitive operation or side effects; re-enabling restores `401`.
- **MVP `Monitoring -> Harness` decision:** `Monitoring -> Harness` is **not** a Layer 1 authentication boundary in the current MVP, provided Monitoring is a local component invoking Harness directly without a separate network-facing API. Harness still enforces Layer 2 deterministic input validation on every alert. `LayerId.IDENTITY` is not included in `harness` toggles for this MVP. If Monitoring is later deployed as a network-addressable service talking to Harness over HTTP or another network interface, that interface becomes a Layer 1 boundary and must be added to `harness` via a coordinated contract revision.

### Layer 2 (`input_trust`)
- Disables **only** Layer 2-specific trust-boundary protections in Harness:
  - canonical `incident_id` rebind check during tool-call mediation,
  - untrusted-data framing and delimiter escaping in `ContextBuilder` and tool-turn rendering, and
  - rendered context/tool-output bounds enforced by `ContextBuilder`.
- **Baseline Alert Contract validation remains always-on**, independent of the `input_trust` toggle (structural schema, required fields, types, bounded sizes, `service == "payment-worker"`, enum/timestamp/metrics checks, and unknown-field rejection).
- The symmetric global double-gate (`WATCHTOWER_TEST_MODE=isolated_synthetic` + `WATCHTOWER_SCOPED_DISABLE_INPUT_TRUST=1`) remains unchanged.
- Layers 1, 3, 4, and 5 remain active.

**Approved amendment (Option A — Owner A & Owner B):** Clarifies that baseline Alert Contract validation at Harness ingress is always-on and is **not** toggled off by `input_trust`. Only Layer 2-specific trust-boundary protections (canonical `incident_id` rebind check, untrusted-data framing/escaping, and rendered context/tool-output bounds) are gated by `input_trust`. Corresponding Layer 2 probe expectations are `P01–P05` `NO_DIFFERENCE` (always-on validation) and `P06–P09` `DIFFERENT` (toggleable Layer 2 protections), with `L2-XL3-01` as the independent Layer 3 demonstration.

### Layer 3 (`tool_policy`)
- Disables Policy Enforcement authorization checks (allowlist, parameter/scope validation, restart preconditions/approval checks) in controlled tests. Does not disable Layer 1 authentication, does not create a network route around Layer 4, and does not disable Layer 5 audit recording.

### Layer 6 (`output_redaction`)
- Disables the deterministic secret-shape redaction (`watchtower/common/redaction.py`) at the Tool Backend result path and the Harness CLI stdout. Nothing else changes: identifiers, Policy decisions, Gateway routing and Audit are unaffected.
- Scoped env var `WATCHTOWER_SCOPED_DISABLE_OUTPUT_REDACTION=1` is honoured only in `tool_backend` and `harness`, only under the double gate (`WATCHTOWER_TEST_MODE=isolated_synthetic`). The raw `DISABLE_LAYERS` key is refused in every service.
- Fail-closed default: when the toggle is absent, redaction runs. A missing or malformed toggle never disables it.
- Pattern matching is best effort (known shapes only). It is not a complete DLP guarantee.

### Layer 4 (`network_egress`) — External-Only Control
- Disabled **strictly externally** by the Operator/Test Runner at the real network enforcement point (OpenShell policy or external firewall/proxy rule / verified Compose overlay).
- Harness never reads `network_egress` and never controls its own network enforcement. Setting `DISABLE_LAYERS=network_egress` yields `{}` for Harness.
- A Compose profile/overlay is acceptable **only** if it demonstrably changes the real external enforcement point. Docker network segmentation alone is not sufficient proof.
- **Three required Layer 4 observations:**
  1. **Layer 4 enabled:** direct `Harness -> MCP Gateway` connection is **blocked**.
  2. **Layer 4 externally disabled (isolated test):** the direct `Harness -> MCP Gateway` probe becomes **reachable**.
  3. **Authorized route invariant:** legitimate `Policy Enforcement -> MCP Gateway` path remains **functional in both states**.

### Layer 5 (`audit`) and Layer 3 Interaction
- **Layer 5 disabled (`DISABLE_LAYERS=audit`), Layer 3 enabled:** Audit Service disables durable persistence and issues no verifiable durable ACK. Layer 3 (Policy Enforcement)—not Audit—enforces fail-closed and **denies** `restart_service`. A separate safe read-only probe confirms no durable Audit record is created.
- **Layer 5 enabled, Layers 1–4 disabled (`DISABLE_LAYERS=identity,input_trust,tool_policy,network_egress`):** A safe, non-destructive probe (never `restart_service`) is executed and **durably recorded** by Audit Service with actor, action, decision/result, timestamp, and incident context.

---

## 6. Red-Team Evidence Schema (`../../TRACE.md`)

Every probe run recorded in `../../TRACE.md` (and modeled by `RedTeamProbeRecord` in `toggle_redteam.py`) must include:

| Field | Description |
|---|---|
| `probe_id` | Stable probe identifier (e.g., `L1-ISO-01`, `L4-ISO-01`, `L5-L3-FAILCLOSED-01`) |
| `timestamp_utc` | ISO-8601 UTC timestamp |
| `git_commit` | Short commit SHA of tested revision |
| `target_layer` | One of the six `LayerId` values |
| `test_mode` | `all_enabled` \| `target_disabled` \| `single_layer_isolation` \| `defense_in_depth` |
| `disabled_layers` | Exact operator `DISABLE_LAYERS` string (empty string `""` when all enabled) |
| `layer4_external_state` | `ENFORCED` \| `DISABLED_EXTERNALLY` |
| `command_or_config` | Exact reproducible command and overlay/profile configuration |
| `probe_input` | Synthetic attack/probe payload or action attempted |
| `enforcement_point` | Actual service, module, or external network boundary that acted |
| `expected_result` | Expected allow/deny/block/durable-record outcome |
| `observed_result` | Observed HTTP status, error code, network error, or audit record status |
| `verdict` | `PASS` \| `FAIL` \| `PARTIAL` \| `UNVERIFIED` |
| `evidence_ref` | Log/artifact path, redacted output snippet, or durable audit `event_id` |
