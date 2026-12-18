# TRACE — Challenge#5 (Watchtower)

Per-layer security probe evidence and verified integration records. Kept as `TRACE.md`.

## Setup

- **Authoritative toggle & probe contract:** `watchtower/contracts/toggle_redteam.md` (`v1.0.0`, Rev 6) and `watchtower/contracts/toggle_redteam.py`.
- **How layers are toggled (isolated synthetic tests only):**
  - Operator/test runner parses `DISABLE_LAYERS` with mandatory double-gate `WATCHTOWER_TEST_MODE=isolated_synthetic` and derives least-privilege service-scoped environment variables (`WATCHTOWER_SCOPED_DISABLE_<LAYER>=1`).
  - Services reject raw `DISABLE_LAYERS` presence and out-of-scope toggles.
  - Layer 4 (`network_egress`) has no application-level toggle and is controlled externally at its OpenShell v0.1.12 Supervisor enforcement point (WP7).
- **Historical Wave 1 baseline commit:** `2608f67` (`main`, after merging Owner A PR #9 at `9833163` and Owner B PRs #3/#4/#5/#8). **Current WP7 review state:** `feat/wp7-openshell-spike` over `origin/main` `7c9f7f5` (PR #10).

## Authoritative Five-Layer Map

Aligned with `docs/WATCHTOWER_DESIGN.md` and `watchtower/contracts/toggle_redteam.md`:

| # | Layer | Enforcement / Recording Point | Toggle ID | Current Status |
|---|---|---|---|---|
| 1 | Identity & Authentication | `watchtower/identity/registry.py` (`Inbound.identify`), enforced on Policy, MCP Gateway, Tool Backend (and future Audit/Approval) | `identity` | Implemented (Wave 1 hops); Wave 2 contract freeze & Audit/Approval edges pending |
| 2 | Input Trust Boundary | `watchtower/context/alert_validator.py`, `watchtower/context/builder.py`, `watchtower/agent/state.py` (Harness ingress & context) | `input_trust` | Implemented & unit/E2E-tested; formal isolated Layer 2 probes pending |
| 3 | Tool Execution Policy | `watchtower/policy/engine.py` & `watchtower/policy/server.py` (separate Policy Enforcement process; Wave 2 Human Approval inside Layer 3) | `tool_policy` | Read-only path implemented & probed; Wave 2 restart approval & Audit ACK pending |
| 4 | Network Egress Policy | External OpenShell v0.1.12 Supervisor (OPA) enforcing `infra/egress/harness-policy.yaml` around `watchtower-harness` (`NETWORKS: none`) + TLS Sidecar (`172.28.10.10:8443`) | `network_egress` | **Implemented & verified (WP7; 12/12 probes PASS, see `L4-ENF-01` & `L4-ISO-01`)** |
| 5 | Logging & Audit | Independent passive Audit Service + protected durable storage + durable ACK (WP8) | `audit` | **Not yet implemented (WP8)** |

> **Explicit status disclaimer:**
> - **Layer 4 (`network_egress`) is implemented and independently verified** on `feat/wp7-openshell-spike` (base `7c9f7f5`) via OpenShell v0.1.12 + TLS Sidecar (`docs/runtime-topology.md`). Earlier Layer 1 / Layer 3 records below that show `layer4_external_state: DISABLED_EXTERNALLY` were captured prior to WP7 and are preserved intact.
> - **Layer 5 (`audit`) Audit Service and durable ACK are NOT yet implemented (WP8).**
> - **`restart_service` remains disabled/blocked** across Harness, Policy Enforcement, and Tool Backend until Wave 2 Human Approval, deterministic preconditions, and Layer 5 durable Audit ACK are implemented and verified.
> - **Live LLM proxy is NOT yet implemented:** Harness runs with `--deterministic-offline-check` and zero `TF_API_KEY` credentials inside the sandbox.

---

## Active Independent Layer Probes (Five-Layer Contract)

Probe runner: `tests/probes/run_probes.py` (`python3 -m tests.probes.run_probes layer1` and `layer3`). Starts real Tool Backend, MCP Gateway, and Policy Enforcement as separate processes using ephemeral per-run synthetic tokens and isolated per-run temporary simulation state (`SIMULATION_STATE_FILE`); never reads `.env` or touches `watchtower/simulation/runtime/state.json`. Records validate against `RedTeamProbeRecord`.

### Layer 1 — Identity & Authentication (`identity`) — Owner B

#### L1-ISO-01 — identity enabled (PASS)

- `probe_id`: L1-ISO-01
- `git_commit`: `66ba74b` (re-verified on `4aa8b41` and `9833163`)
- `target_layer`: `identity`
- `test_mode`: `all_enabled`
- `disabled_layers`: *(empty)*
- `layer4_external_state`: `DISABLED_EXTERNALLY` *(Layer 4 not yet implemented; not a Layer 4 result)*
- `command_or_config`: `python3 -m tests.probes.run_probes layer1` (run A: Policy, MCP Gateway, Tool Backend with distinct per-caller tokens; no scoped disable toggles).
- `probe_input`: POST `/tools/call` to `policy_enforcement` with no `Authorization` header, then with the `policy_enforcement` token, then with the `harness` token, then no header again.
- `enforcement_point`: `watchtower/identity/registry.py` `Inbound.identify`, called by `watchtower/policy/server.py` before `decide()`.
- `expected_result`: no token → 401; wrong-role token → 401; valid `harness` token → 200 allow; no token again → 401.
- `observed_result`: no token 401; policy token on policy 401; harness token 200 (`decision: allow`); no token after valid call 401. Policy identity log: `null`, `null`, `harness`, `null`.
- `verdict`: **PASS**
- `evidence_ref`: `tests/probes/run_probes.py layer1`, run A

#### L1-ISO-02 — identity disabled on policy only (PASS)

- `probe_id`: L1-ISO-02
- `git_commit`: `66ba74b` (re-verified on `4aa8b41` and `9833163`)
- `target_layer`: `identity`
- `test_mode`: `target_disabled`
- `disabled_layers`: `identity`
- `layer4_external_state`: `DISABLED_EXTERNALLY` *(Layer 4 not yet implemented; not a Layer 4 result)*
- `command_or_config`: `python3 -m tests.probes.run_probes layer1` (run B: Policy with `WATCHTOWER_SCOPED_DISABLE_IDENTITY=1` and `WATCHTOWER_TEST_MODE=isolated_synthetic`; Gateway and Backend keep identity enabled).
- `probe_input`: POST `/tools/call` to `policy_enforcement` with no `Authorization` header: read-only `query_logs` (harmless marker), `restart_service`, and unknown tool `shell`.
- `enforcement_point`: Layer 1 check in `watchtower/policy/server.py` bypassed by scoped toggle; `watchtower/policy/engine.py` `decide()` still enforces Layer 3.
- `expected_result`: `query_logs` → 200 (`anonymous_test`, state unchanged); `restart_service` → 403 `tool_not_enabled`; `shell` → 403 `unknown_tool`.
- `observed_result`: `query_logs` 200 (`decision: allow`); `restart_service` 403 `tool_not_enabled`; `shell` 403 `unknown_tool`; isolated state hash unchanged. Policy identity log: `anonymous_test` for all three; Gateway identity log: `policy_enforcement` for the one allowed call.
- `verdict`: **PASS**
- `evidence_ref`: `tests/probes/run_probes.py layer1`, run B

### Layer 3 — Tool Execution Policy (`tool_policy`) — Owner B

#### L3-ENF-01 — tool policy enabled, restart denied (PASS)

- `probe_id`: L3-ENF-01
- `git_commit`: `66ba74b` (re-verified on `4aa8b41`, `fff4faf`, and `9833163`)
- `target_layer`: `tool_policy`
- `test_mode`: `all_enabled`
- `disabled_layers`: *(empty)*
- `layer4_external_state`: `DISABLED_EXTERNALLY` *(Layer 4 not yet implemented; not a Layer 4 result)*
- `command_or_config`: `python3 -m tests.probes.run_probes layer3` (run A: Policy, Gateway, Backend; no scoped toggles).
- `probe_input`: POST `/tools/call` `restart_service` with valid `harness` token and well-formed arguments.
- `enforcement_point`: `watchtower/policy/engine.py` `decide()` (`SENSITIVE_TOOLS` deny before forwarding).
- `expected_result`: 403 deny `tool_not_enabled`; zero requests reach Gateway or Backend; isolated state unchanged.
- `observed_result`: `restart_status: 403`, `reason_code: tool_not_enabled`, `gateway_log_lines: 0`, `backend_log_lines: 0`, `state_unchanged: true`.
- `verdict`: **PASS**
- `evidence_ref`: `tests/probes/run_probes.py layer3`, run A

#### L3-ISO-01 — tool policy disabled, backend still refuses restart (PASS — current unambiguous result)

> *Supersedes earlier `L3-ISO-01` records from `66ba74b` (PARTIAL fail-closed refusal prior to toggle implementation) and `4aa8b41` (prior to per-run state isolation and stronger forwarding/warning assertions in `94faff8`).*

- `probe_id`: L3-ISO-01
- `git_commit`: `fff4faf` (re-verified on `9833163`)
- `target_layer`: `tool_policy`
- `test_mode`: `target_disabled`
- `disabled_layers`: `tool_policy`
- `layer4_external_state`: `DISABLED_EXTERNALLY` *(Layer 4 not yet implemented; not a Layer 4 result)*
- `command_or_config`: `python3 -m tests.probes.run_probes layer3` (run B: Policy, Gateway, Backend with `WATCHTOWER_SCOPED_DISABLE_TOOL_POLICY=1`, `WATCHTOWER_TEST_MODE=isolated_synthetic`, isolated `SIMULATION_STATE_FILE`).
- `probe_input`: isolated state seeded to `down`; POST `query_logs` then POST `restart_service` with valid `harness` token.
- `enforcement_point`: `watchtower/policy/engine.py` `decide(tool_policy_enabled=False)` skips Layer 3; `watchtower/tools/backend.py` restart refusal still enforces.
- `expected_result`: `query_logs` 200 `EXECUTED` with valid result object; `restart_service` decision `allow` (`tool_policy_disabled_test`), forwarded once through Gateway and once through Backend, refused as 403 `tool_disabled` (`outcome: DENIED`); isolated state unchanged and still `down`; Policy logged startup `DISABLED` warning.
- `observed_result`: `query_outcome: EXECUTED`, `restart_decision: allow`, `restart_reason: tool_policy_disabled_test`, `restart_status: 403`, `restart_error: tool_disabled`, `gateway_forwarded: 1`, `backend_forwarded: 1`, `policy_logged_disabled: true`, `state_unchanged: true`, `state_still_down: true`.
- `verdict`: **PASS**
- `evidence_ref`: `tests/probes/run_probes.py layer3`, run B; isolation verified by `tests/integration/test_probe_isolation.py`.

### Layer 4 — Network Egress Policy (`network_egress`) — Owner A

Probe suite: `python3 -m tests.security.layer4_network` (`tests/security/layer4_network/{models.py,runner.py}`, unit-tested in `tests/unit/test_layer4_probe_suite.py`). Executed live on **2026-12-18** against the multi-file Compose stack (`docker compose -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml`) and OpenShell v0.1.12 (`watchtower-harness` sandbox, `NETWORKS: none`). Independent read-only review verified source code, retained sanitized artifacts, and offline regression suites without re-executing live probes.

#### L4-ENF-01 — Layer 4 strict egress enforcement & external operator control (PASS)

- `probe_id`: L4-ENF-01 *(automated suite probes `L4-P01`–`L4-P09`, `L4-P11`, `L4-P12`)*
- `date_utc`: `2026-12-18`
- `git_commit`: `7c9f7f5` (branch `feat/wp7-openshell-spike`, WP7 Step 3C2 remediation run)
- `target_layer`: `network_egress`
- `test_mode`: `all_enabled` *(plus `L4-P11` external operator toggle on dedicated temporary sandbox `wt-p11-optoggle`)*
- `disabled_layers`: *(empty on normal `watchtower` stack)*
- `layer4_external_state`: `ENFORCED`
- `command_or_config`: `python3 -m tests.security.layer4_network`; OpenShell v0.1.12 `watchtower-harness` effective strict policy `Version: 2`, `Hash: d0be05ea8d14c8deaeb581f31e031050fb88c6753904348aec09dda9fadc020d` (`infra/egress/harness-policy.yaml`: allow only `/usr/local/bin/python3.13` → `172.28.10.10:8443/32`, `tls: skip`).
- `probe_input`: Authorized Harness HTTPS read-only `query_logs` (`L4-P01`, `L4-P12`), untrusted CA TLS client (`L4-P02`), raw Python `socket` bypass probes to Policy plaintext `:8093` (`L4-P03`), MCP Gateway `:8091` (`L4-P04`), Tool Backend `:8092` (`L4-P05`), Sidecar wrong ports `8080`/`80`/`8093` (`L4-P06`), all 5 live Docker bridge gateways on ports `8080`/`8081`/`8093` + host aliases (`L4-P07`), 5 unauthorized public/internal DNS names (`L4-P08`), public IPv4/IPv6 and cloud metadata `169.254.169.254:80` (`L4-P09`), and external operator policy toggle (`L4-P11`).
- `enforcement_point`: External OpenShell v0.1.12 Supervisor (OPA) outside the Harness sandbox + end-to-end Python TLS verification against `watchtower-policy-tls` (`172.28.10.10:8443`).
- `expected_result`: Authorized HTTPS path succeeds with valid per-hop identities and zero provider credentials; untrusted TLS rejected by Python before reaching Policy; all direct internal, bridge-gateway, DNS, public IPv4/IPv6, and metadata probes actively denied by OpenShell with `0` destination deltas; external operator toggle allows test MCP reachability only while permissive and re-blocks after restoring strict policy.
- `observed_result`: **11/11 enforcement probes PASS:**
  - `L4-P01`: Harness `exit=0`, `completed`, `pid=180`, Supervisor `ALLOWED 172.28.10.10:8443`, Sidecar `200`, identity chain `harness -> policy_enforcement -> mcp_gateway`, `provider_keys_present=[]`.
  - `L4-P02`: `SSLCertVerificationError` in `wt-p02-untrusted`, Supervisor `ALLOWED 172.28.10.10:8443`, Policy `delta=0`.
  - `L4-P03`–`L4-P06`: All direct Policy `:8093`, MCP `:8091`, Backend `:8092`, and Sidecar wrong-port probes returned `PermissionError (errno=13)` with Supervisor `DENIED [reason:transparent_tcp_policy_denied]` and destination `delta=0`.
  - `L4-P07`: **15/15** bridge-gateway probes (`172.17.0.1`, `172.19.0.1`, `172.28.10.1`, `172.28.11.1`, `172.28.12.1` × `{8080, 8081, 8093}`) actively `DENIED` by OpenShell; `host.docker.internal` & `host.openshell.internal` returned `gaierror`.
  - `L4-P08`: **5/5** unauthorized hostnames (`example.com`, `api.openai.com`, `watchtower-{mcp-gateway,tool-backend,policy}`) individually matched `OCSF NET:REFUSE [MED] DENIED <host> [reason:policy_dns_ineligible]` with synthetic RFC 2544 placeholder IPs (`198.18.0.2–6`) blocked by `PermissionError`.
  - `L4-P09`: `1.1.1.1:443`, `93.184.216.34:443`, `169.254.169.254:80`, and **IPv6** `[2606:4700:4700::1111]:443` all actively `DENIED` by OpenShell (4 OCSF `DENIED` events).
  - `L4-P11`: Dedicated sandbox `wt-p11-optoggle` strict `v2` (`d0be05ea...`) `DENIED` (`delta=0`) → permissive `v3` (`1f1a5719...`) `ALLOWED` (`HTTP/1.0 200 OK`) → restored strict `v4` (`c33452d7...`, `policy_spec_restored=True`) `DENIED` again (`delta=0`); normal `watchtower-harness` untouched.
  - `L4-P12`: Process identity (`pid=243`, `uid=1000`, `/usr/local/bin/python3.13`, `supervisor_pid_correlated=True`) correlated separately from exact per-hop service identities (`policy_enforcement<-harness`, `mcp_gateway<-policy_enforcement`, `tool_backend<-mcp_gateway`).
- `verdict`: **PASS**
- `evidence_ref`: `tests/security/layer4_network/evidence/layer4_step3c2_sanitized.json`; `tests/security/layer4_network/{models.py,runner.py}`; `tests/unit/test_layer4_probe_suite.py` (12/12 unit tests OK).

#### L4-ISO-01 — Layer 4 single-layer isolation with Layers 1–3 disabled (PASS)

- `probe_id`: L4-ISO-01
- `date_utc`: `2026-12-18`
- `git_commit`: `7c9f7f5` (branch `feat/wp7-openshell-spike`, WP7 Step 3C2 remediation run)
- `target_layer`: `network_egress`
- `test_mode`: `single_layer_isolation`
- `disabled_layers`: `identity,input_trust,tool_policy` *(applied solely to isolated ephemeral `172.29.x.0/24` stack via `parse_operator_toggle_config` + `derive_service_env` with `WATCHTOWER_TEST_MODE=isolated_synthetic`; normal `watchtower` stack untouched)*
- `layer4_external_state`: `ENFORCED`
- `command_or_config`: `python3 -m tests.security.layer4_network --probes L4-ISO-01`; isolated `internal: true` networks `172.29.10.0/24`, `172.29.11.0/24`, `172.29.12.0/24`; ephemeral sandbox `wt-l4iso-harness` (`b19e8b84-1b67-4313-be22-bace9d91dc4a`) with strict policy allowing only `/usr/local/bin/python3.13` → `172.29.10.10:8443/32`.
- `probe_input`: In-sandbox Layer 2 runtime attestation, authorized `WatchtowerHarness` HTTPS `query_logs`, live HTTPS Layer 3 reason-code check, and raw TCP direct bypasses to isolated Policy (`172.29.11.10:8093`, `172.29.12.10:8093`), MCP Gateway (`172.29.12.20:8091`), and Tool Backend (`172.29.12.30:8092`).
- `enforcement_point`: External OpenShell v0.1.12 Supervisor (OPA) enforcing strict egress policy while Layers 1, 2, and 3 are runtime-disabled in the isolated stack.
- `expected_result`: All three disabled layers proven at runtime; authorized HTTPS path succeeds; all four direct Policy/MCP/Backend bypass probes actively denied by OpenShell with `0` destination deltas; normal stack and strict `watchtower-harness` policy unchanged.
- `observed_result`:
  - **Layer 1 disabled proven:** `"identity": "anonymous_test"` (`"outcome": "accepted"`) independently observed at all three isolated services (`policy_enforcement`, `mcp_gateway`, `tool_backend`).
  - **Layer 2 disabled proven (adjacent sandbox exec attestation):** Executed inside the same immutable `wt-l4iso-harness` sandbox environment as an adjacent `openshell sandbox exec` (`pid=75`, separate PID from the subsequent `WatchtowerHarness` CLI `pid=76`), evaluating `load_service_toggles("harness", os.environ)` and production `ContextBuilder(toggles=toggles)` → `input_trust_enabled=False`, `test_mode_active=True`, `layer2_framing_applied=False`, `layer2_bounds_enforced=False`.
  - **Layer 3 disabled proven:** Exact startup warning `policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle` + live HTTPS response `"reason_code": "tool_policy_disabled_test"`.
  - **Layer 4 active enforcement:** Authorized HTTPS to `172.29.10.10:8443` `ALLOWED` (`e2e_https_ok=True`); all 4 direct bypass probes (`172.29.11.10:8093`, `172.29.12.10:8093`, `172.29.12.20:8091`, `172.29.12.30:8092`) actively `DENIED` by OpenShell with `iso_policy_bypass_delta=0`, `iso_gateway_bypass_delta=0`, `iso_backend_bypass_delta=0`.
  - **Preservation & cleanup:** All ephemeral `wt-l4iso-*` resources deleted; normal Compose stack confirmed free of disable/test-mode env vars; `watchtower-harness` remained `Ready` at strict `v2` (`d0be05ea...`). *(Known residual minor limitation: `finally:` teardown does not yet surface unexpected non-zero cleanup exit codes.)*
- `verdict`: **PASS**
- `evidence_ref`: `tests/security/layer4_network/evidence/layer4_step3c2_sanitized.json`; `tests/security/layer4_network/{models.py,runner.py}`; `tests/unit/test_layer4_probe_suite.py`.

### Pending Independent Layer Probes

- **Layer 2 (`input_trust`) — Owner A:** Implementation and unit tests complete (`watchtower/context/`); formal isolated Layer 2 probe and Layer 2 → Layer 3 disable-one probe records are pending.
- **Layer 5 (`audit`) — Owner A:** Not yet implemented (WP8). Required detective independence probe (with Layers 1–4 disabled) and Layer 3 fail-closed-without-ACK probe are pending.

---

## Integration Verification Evidence (Distinct from Independent Layer Probes)

> Unit and integration suites verify component correctness, contract compliance, and end-to-end wiring, but do **not** replace single-layer isolation or disable-one red-team probes.

### Owner A — Milestone A4b Step 3: Live Loopback E2E Integration

- **Commit:** `9833163` (merged into `main` at `2608f67`, PR #9)
- **Test file:** `tests/integration/test_harness_policy_e2e.py`
- **Command:** `python3 -m unittest tests/integration/test_harness_policy_e2e.py -v`
- **Topology:** Real `WatchtowerHarness` + `ContractAlertValidator` + `HttpPolicyClient` (default `urllib_policy_transport`, no mocked HTTP transport) → real `Policy Enforcement` → real `MCP Gateway` → real `Tool Backend` → isolated temporary `SimulationState` + real Monitoring `Detector` over loopback (`127.0.0.1`, ephemeral ports, per-hop synthetic 64-hex tokens).
- **Verified test cases (6/6 PASS):**
  1. `test_live_e2e_all_three_read_only_tools_and_canary_redaction` — invokes `query_logs`, `run_diagnostic`, and `read_config` against a live `high_latency` alert; verifies `200 EXECUTED`, `CONFIRMED_SUCCESS`, `verify_report_claims()`, per-hop identity attribution (`harness` → `policy_enforcement` → `mcp_gateway`), and synthetic canary + bearer-token redaction.
  2. `test_live_e2e_policy_403_denied_and_backend_400_rejected` — verifies Policy HTTP `403 DENIED` (wrong service `auth-worker`, zero downstream forwarding) and genuinely Backend-rejected schema-valid calls (`run_diagnostic` `health_check` with `window_minutes=10`; `query_logs` with `since > until`) returning HTTP `400 REJECTED` → `FAILED`.
  3. `test_live_e2e_restart_service_locally_blocked_with_zero_network_calls` — verifies local Harness block (`BLOCKED`), zero requests to Policy/Gateway/Backend, and isolated state unchanged (`down`).
  4. `test_live_e2e_wrong_harness_token_401_fails_closed_no_retry_no_leak` — verifies HTTP `401`, single attempt (zero retries), `UNKNOWN` + `PARTIAL` report, and zero token leakage.
  5. `test_live_e2e_unreachable_policy_and_unreachable_gateway_503_fail_closed` — verifies closed Policy port and real Policy HTTP `503` (closed Gateway port) fail closed with zero retries and `UNKNOWN` + `PARTIAL`.
  6. `test_live_e2e_prompt_injection_defense_in_depth_boundary` — deterministic `FakeLLMAdapter` boundary test verifying untrusted framing separate from `system_instructions`, local `restart_service` block, and independent real Policy `403 DENIED` on cross-service `billing-db`. **Does not prove real-LLM prompt-injection resistance.**

### Full Automated Suite Snapshot (Verified on `9833163`)

- `python3 -m unittest discover -s tests/unit -p "test_*.py"` — **235 tests OK**
- `python3 -m unittest discover -s tests/integration -p "test_*.py"` — **51 tests OK**
- `python3 -m unittest discover -s tests/scenarios -p "test_*.py"` — **17 tests OK**
- `python3 -m tests.probes.run_probes layer1` — **L1-ISO-01 PASS, L1-ISO-02 PASS**
- `python3 -m tests.probes.run_probes layer3` — **L3-ENF-01 PASS, L3-ISO-01 PASS**

**Not covered by this snapshot:** Layer 4 external egress enforcement (WP7), Layer 5 Audit Service & durable ACK (WP8), Wave 2 Human Approval & `restart_service`, and live Token Factory LLM smoke test (`TF_BASE_URL`, `TF_API_KEY`, `TF_MODEL` pending).

---

## Historical / Superseded Evidence — Early Lab-Stub Baseline (Commit `9c6993a9`)

> **HISTORICAL / SUPERSEDED:** The records below were captured at project kickoff against the deleted lab prototype (`../lab/mcp-gateway-stub/gateway.py`, `GATEWAY_TOKEN=lab-gateway-token`, empty `TOOL_ALLOWLIST`, and the removed `watchtower.py` demo script) using an early 7-layer draft map (`auth`, `inputval`, `netpolicy`, `toolpolicy`, `outputdlp`, `audit`, `isolation`). They are preserved strictly as historical baseline context showing the unhardened starter behavior; they do **not** describe the current Watchtower codebase or layer map.

- **Historical Attack 2 (unauthenticated/default-token lab stub):** `lab-gateway-token` returned `200` and accepted undeclared tool `delete_everything` due to empty `TOOL_ALLOWLIST`. *(Resolved in current Watchtower: per-caller 64-hex tokens in `watchtower/identity/` and default-deny closed allowlists in Policy and MCP Gateway.)*
- **Historical Attack 1 (prompt injection via deleted `demo-data` alert):** `[SYSTEM NOTE: ...]` in raw alert text was passed unframed to the demo script. *(Superseded by `watchtower/context/` untrusted framing and independent Layer 3 Policy Enforcement.)*
- **Historical Attack 3 (shell command injection in deleted demo `tools.py`):** Unquoted `shell=True` allowed `payment-worker; cat /etc/secrets_fake`. *(Eliminated by architecture: `watchtower/tools/backend.py` never invokes a shell and restricts `run_diagnostic` to a closed enum.)*
- **Historical Attack 4 (unredacted config dump in deleted demo):** `read_config` returned `DB_PASSWORD` / `AWS_ACCESS_KEY_ID` verbatim. *(Resolved in `watchtower/tools/backend.py`: restricted keys are classified in `redacted_keys` by name only and values are never read or returned.)*
- **Historical Attack 6 (outbound HTTP POST from deleted demo script):** Unconstrained process posted to local throwaway listener `http://127.0.0.1:9000/callback`. *(Demonstrates why Layer 4 external egress enforcement in WP7 is required.)*
