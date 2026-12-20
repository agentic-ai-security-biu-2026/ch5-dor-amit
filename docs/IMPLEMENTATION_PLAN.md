# Watchtower – Implementation Plan

**Status:** Working implementation roadmap  
**Project:** Challenge #5 – Seven Layers Deep  
**Depends on:** `WATCHTOWER_DESIGN.md` and `TEAM_WORK_SPLIT.md`

> This is the implementation roadmap for the Watchtower MVP. It is a planning document, not evidence that a component or security layer has already been implemented or tested. Challenge deliverables and evaluation criteria must be checked against the current official `README.md` and `GUIDE.md`.

## 1. Implementation principles

1. Build a **thin, working end-to-end baseline** first; do not wait for all four scenarios or every business feature before starting security-layer implementation.
2. Begin implementing and testing the five security layers (plus Layer 6, output redaction, approved 2026-12-21) immediately after the baseline vertical slice is usable.
3. Keep minimum safe boundaries from the first executable tool call. Never expose arbitrary tools, shell commands, filesystem access, or unrestricted actions in the baseline.
4. Treat layer independence as an architectural requirement from Phase 0, not as a late testing task.
5. Define and review shared contracts before parallel implementation.
6. Keep one accountable owner per component and one source of truth per state domain.
7. Prefer a small number of services/modules over unnecessary microservices. Separate components where separation creates a real, independently enforced security boundary.
8. Do not claim a layer works until its enforcement point and relevant independent tests pass.
9. Keep simulation data synthetic. Do not connect to real payment infrastructure or customer data.
10. Record test evidence as work progresses. `TRACE.md` must not be left until the final 48 hours.
11. Keep the existing lab infrastructure changes intentional and documented. Do not change runtime technology merely to match a preference in an example guide; prove the required security behavior in the chosen environment.

## 2. Target logical architecture

```text
Monitoring System ──> Alert Ingestion / Harness
                            │
                            ├──> Context Builder ──> LLM Adapter ──> Token Factory
                            │          ▲                    │
                            │          └──── structured findings / tool calls
                            │
                            └── Tool request
                                  │
                           Policy Enforcement
                                  │
                              MCP Gateway
                                  │
                             Tool Backend
                                  │
                       Payment Worker Simulation

On-call Engineer ──> Approval Interface ──> Policy Enforcement

Relevant components ──> Audit Service ──> Protected Audit Storage

Harness runs inside the verified Layer 4 runtime/network boundary.
Scenario Controller ──> Payment Worker Simulation
```

The source code may live in **one monorepo** with clearly separated modules; this does not imply a single runtime process. At runtime, use a small set of separate services/processes wherever independent security boundaries require them:

- **Harness / Agent:** runs inside the actual Layer 4 runtime/network enforcement boundary. A policy applied only to a container does not constrain a Harness process running on the host.
- **Policy Enforcement:** a separate service/process from Harness and MCP Gateway; it is the independent Layer 3 authorization point.
- **MCP Gateway:** a separate service/process from both Harness and Policy Enforcement; it accepts tool traffic only through the authorized Policy Enforcement path/identity.
- **Audit Service:** a separate service/process with protected storage and a restricted writer interface.

Tool Backend and Payment Worker Simulation may share one service/process. Other logical components (for example Monitoring, Scenario Controller, and Approval Interface) may be lightweight processes, scripts, or modules where this does not weaken a required trust boundary. Do not create a microservice or container solely to mirror a folder name.

## 3. Proposed repository layout

This is a proposed monorepo layout, not a requirement to create every directory before its owner needs it. Adapt filenames and language-specific extensions after the Phase 1 language/framework decision. Keep the challenge-facing documents at the repository root.

```text
ch5-<team-slug>/
├── docs/
│   ├── WATCHTOWER_DESIGN.md
│   ├── IMPLEMENTATION_PLAN.md
│   ├── TEAM_WORK_SPLIT.md
│   └── runtime-topology.md
│
├── watchtower/
│   ├── agent/                 # Owner A: Harness, loop, state, workflow, report
│   ├── llm/                   # Owner A: provider-neutral Adapter / Token Factory
│   ├── context/                # Owner A: validation, trust labels, provenance
│   ├── contracts/              # Shared schemas; one editor per contract
│   ├── identity/               # Owner B: identity and credential integration
│   ├── policy/                 # Owner B: independent Layer 3 enforcement
│   ├── approval/                # Owner B: authenticated On-call approval
│   ├── mcp_gateway/            # Owner B: separate MCP Gateway integration
│   ├── tools/                  # Owner B: Tool Backend and four tools
│   ├── simulation/             # Owner B: Payment Worker state and scenarios
│   ├── monitoring/             # Owner B: rule-based detection and alerts
│   └── audit/                  # Owner A: Layer 5 Audit Service / event model
│
├── infra/                      # Owner A: runtime topology and Layer 4
│   ├── openshell/
│   ├── egress/
│   └── scripts/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── scenarios/
│   └── security/
│       ├── layer1_identity/    # Owner B
│       ├── layer2_input_trust/ # Owner A
│       ├── layer3_tool_policy/ # Owner B
│       ├── layer4_network/     # Owner A
│       └── layer5_audit/       # Owner A
│
├── compose.yaml                # Owner A: shared service names/topology
├── compose.layer4.yaml         # Owner A: external Layer 4 enforcement wiring
├── compose.backend-dev.yaml    # Owner B: isolated backend development override
├── .env.example
├── .gitignore
├── SCENARIO.md
├── TRACE.md
├── SUBMIT.md
├── README.md
└── LICENSE                     # Apache-2.0
```

**Architecture decision:** Keep one monorepo with modular code ownership. At runtime, preserve separate security boundaries/processes for Harness (inside the actual Layer 4 enforcement boundary), Policy Enforcement, MCP Gateway, and Audit Service. Tool Backend and Payment Worker Simulation may be co-located. Monitoring and Scenario Controller may be lightweight modules/processes if this does not weaken a required boundary. Do not create a microservice or container merely because a folder exists.

**Compose ownership rule:** Owner A maintains the shared `compose.yaml` service topology and the Layer 4 overlay. Owner B maintains `compose.backend-dev.yaml` so Backend/Simulation can be run and tested locally without waiting for OpenShell or Layer 4 work. The backend-development override is for isolated development/testing; it must not create a production or integrated-runtime path that bypasses required security boundaries. The current adjacent lab workspace may be used during the technical spike, but the final submitted repository must contain or reproducibly provision every required runtime/configuration artifact; it must not depend on an undocumented local sibling directory.

## 4. Component implementation plan

| Component | Responsibilities | Key dependencies | Completion evidence |
|---|---|---|---|
| Alert Ingestion | Validate alert schema and service scope; create incident | Alert Contract | Valid/invalid alert tests |
| Harness | Own state, workflow, budgets, tool mediation, reporting | Alert, Tool, Policy, LLM contracts | End-to-end investigation without bypass |
| LLM Adapter | Provider-specific request/response translation; normalize final response, tool call, and model error | Token Factory API configuration | Structured-tool-call and error-normalization contract tests |
| Context Builder | Build focused context; preserve trust labels, raw evidence, and provenance | Context / Evidence model | Tests for untrusted content, truncation, and omissions |
| Policy Enforcement | Default-deny tool authorization, parameter/scope/precondition checks, approval verification | Tool, identity, approval contracts | Allow/deny tests; direct bypass blocked |
| MCP Gateway integration | Carry only approved tool requests to backend | Gateway API / tool schemas | Authenticated integration tests |
| Tool Backend | Implement four tools with validation and structured errors | Simulation API | Tool contract tests |
| Payment Worker Simulation | Own shared service state, metrics, logs, config, scenarios | Simulation contract | Deterministic scenario tests |
| Monitoring System | Rule-based detection and structured alerts | Simulation state | Threshold-to-alert tests |
| Scenario Controller | Activate/reset deterministic scenarios | Scenario definitions | Repeatable reset/replay tests |
| Approval Interface | Authenticate simulated On-call and record action-specific decision | Identity / approval contracts | Denied, expired, replay, wrong-action tests |
| Audit Service | Persist structured security and operational events; ACK only after durable persistence | Audit event contract | Persistence, redaction, failure, tamper-evidence tests |
| Egress enforcement | Restrict outbound destinations from the actual Harness runtime | Runtime and network topology | Direct-to-MCP bypass and allowed/denied destination tests |

## 5. Shared interface, toggle, and test contracts — freeze in two waves

Create a `contracts/` area (or equivalent shared schemas). Only cross-owner interfaces that block integration must be jointly frozen before parallel coding. Internal module contracts owned and implemented by one contributor can be developed in parallel and reviewed when their first consumer is ready.

### Contract freeze schedule

| Wave | Must be agreed | Why / gate |
|---|---|---|
| **Wave 1 — before the thin baseline starts** | Alert Contract; Tool Contract; basic read-only Policy request/decision contract; `DISABLE_LAYERS` identifiers and operator-only semantics | These define the first cross-team end-to-end path and the safe test-mode boundary. Once these are approved, A and B can start coding in parallel. |
| **Wave 2 — immediately after coding begins, before dependent security work** | Identity / Credential Contract; Audit Event / durable-ACK Contract; Approval Contract; sensitive-action extension to the Policy contract | These are required before Layer 1/Layer 5 integration and before any restart workflow is implemented or enabled. |

The following are owner-managed internal contracts and do **not** block the Wave 1 baseline: Simulation state API (B), LLM Adapter request/response normalization (A), Context/Evidence model (A), and Report schema (A). Their owner should provide a small mock/fixture and document the interface before another owner depends on it.

### 5.1 Alert Contract

Required fields:
- `incident_id`
- `service`
- `incident_type`
- `severity`
- `timestamp`
- `description`
- `metrics`

Rules:
- Harness validates types and required fields.
- `service` must equal `payment-worker`.
- Description and externally supplied text are untrusted data.
- The incoming `incident_id` is treated as an external correlation value only. Harness creates/maintains the canonical internal incident ID in trusted state; every downstream tool request resolves that canonical value from Harness state, never from a later alert/log/tool/LLM payload. Conflicting rebind attempts are rejected.

### 5.2 Tool Contract

Tools:
- `query_logs`
- `run_diagnostic`
- `read_config`
- `restart_service`

Each contract must define:
- Input schema, required/optional fields, types, limits, and allowed values.
- Output schema and status semantics.
- Error codes and retryability.
- Service scope.
- Whether the operation is read-only or consequential.
- Audit events emitted.

Existing design details:
- `query_logs`: service, start/end time, optional severity and limit; output includes query range, total matches, returned count, truncation indicator, and bounded log entries.
- `run_diagnostic`: one of `health_check`, `resource_usage`, `error_rate`; optional time window where applicable; output includes status, result, thresholds where relevant, and anomalies.
- `read_config`: allowlisted `config_keys`; output distinguishes returned values, redacted keys, and unavailable keys.
- `restart_service`: service, reason, incident ID, evidence reference/summary; trusted incident ID is bound by Harness. Approval is not an LLM argument or an LLM decision.

The baseline may initially expose only the read-only operations needed for its vertical slice. `restart_service` must remain unavailable/denied until Layer 3 policy, authenticated approval, deterministic preconditions, and durable audit acknowledgment are implemented and verified.

### 5.3 Policy Contract

Harness sends a structured tool request to Policy Enforcement. **Wave 1 freezes the read-only request/decision path** (authenticated caller context, tool name/arguments, trusted incident reference, allow/deny and reason). **Wave 2 extends it for sensitive actions** with pending approval, approval re-verification, deterministic restart preconditions, and durable Audit ACK. Define:
- Caller identity / authenticated service context.
- Tool name and validated arguments.
- Trusted incident context reference.
- Policy decision: allow / deny / pending approval.
- Reason code and correlation identifiers.
- How approval is requested and re-verified.

Policy Enforcement must not trust an LLM-provided `evidence_summary` as the sole proof of restart preconditions. It validates required facts against trusted state/evidence references.

### 5.4 Approval Contract — Wave 2

Approval record should bind:
- Approver identity and role.
- Incident ID.
- Service.
- Exact action.
- Expiry.
- Unique approval identifier / one-time consumption state.
- Decision and timestamp.

Approval must be explicitly authenticated and atomically consumed to prevent replay or concurrent reuse. Human approval remains part of Layer 3 for the MVP; it is not a separate layer. (Layer 6 is output redaction, a separate layer; see `WATCHTOWER_DESIGN.md` §8.)

### 5.5 Audit Event and acknowledgement Contract — Wave 2

Minimum fields proposed:
- `event_id`
- system-generated timestamp
- `incident_id` where applicable
- `event_type`
- `severity`
- `source`
- `actor`
- `action`
- `decision`
- `reason`
- bounded/redacted `metadata`

Delivery states must remain distinct:
- **Generated:** event exists in the producing component.
- **Queued:** event is buffered locally or awaiting delivery; this is not durable persistence.
- **Durably persisted:** Audit Service has committed the event to protected storage and may return a durable ACK.

Audit Service is passive: it records and returns an ACK only after durable persistence. Policy Enforcement (Layer 3), not Audit Service (Layer 5), enforces fail-closed behavior for `restart_service`. If the required durable ACK is missing, times out, or cannot be verified, Policy Enforcement denies the restart. A queued event is not a durable ACK.

### 5.6 Simulation Contract — owner-managed by B

Define read interfaces for service state, metrics, logs, and approved config; define controlled write operations for Scenario Controller and restart execution. All tools must observe the same state. Scenario reset must not erase audit history. This internal B-owned interface does not block A from starting the Harness against the Wave 1 Alert/Tool fixtures.

### 5.7 Identity / Credential Contract — Wave 2

Define and approve this contract before implementing Layer 1 or integrating authenticated service-to-service calls:
- Identity inventory for Monitoring, Scenario Controller, Harness, Policy Enforcement, MCP Gateway, Tool Backend, Audit Service, Approval Interface, and the simulated On-call Engineer.
- A unique identity for each service that crosses a protected boundary; identities must not be shared between unrelated services.
- Credential provisioning and external injection (environment/secret mechanism appropriate for the local MVP); credentials must never be committed or placed in LLM context, alerts, reports, or logs.
- Required scopes and which service validates each identity at each boundary.
- Expiry, rotation, revocation, and behavior for missing, invalid, expired, revoked, or wrong-scope credentials.
- Explicit lab-only treatment of the simulated On-call identity and how that identity is authenticated for approval.

Layer 1 establishes who is calling. It does not make the Layer 3 authorization decision. The contract is drafted by B and reviewed by A.

### 5.8 Toggle & Red-Team Contract — Wave 1 requirement

Adopt the following proposed MVP convention consistently with `WATCHTOWER_DESIGN.md`:

```env
# Empty means all six layers are enabled.
DISABLE_LAYERS=

# Example: controlled independence test only
DISABLE_LAYERS=identity,input_trust,tool_policy
```

Stable identifiers:

| Identifier | Layer |
|---|---|
| `identity` | Layer 1 — Identity & Authentication |
| `input_trust` | Layer 2 — Input Trust Boundary |
| `tool_policy` | Layer 3 — Tool Execution Policy |
| `network_egress` | Layer 4 — Network Egress Policy |
| `audit` | Layer 5 — Logging & Audit Trail |

Rules to implement:
- All layers are enabled by default; empty `DISABLE_LAYERS` means none are disabled.
- Only operator/test configuration controls toggles. The Agent/LLM cannot read-modify or set them through a tool/API.
- Unknown identifiers or malformed configuration cause an explicit configuration/startup error; they must not silently change enforcement.
- A toggle disables only the named layer's enforcement/recording behavior in an isolated test. It must not disable unrelated components or silently create a bypass.
- Test mode must be visibly separated from normal runtime configuration and restricted to local synthetic-data tests. Never expose layer-disable controls in a shared or real environment.
- Layer 2 toggle affects only Layer 2-specific Harness trust-boundary protections (canonical `incident_id` rebind check, untrusted-data framing/escaping, and rendered context/tool-output bounds). It does not disable always-on baseline Alert Contract validation or external Layer 3/4 controls.
- Layer 3 toggle disables the policy decision being tested but does not create a network route around Layer 4.
- `network_egress` is a declarative test selection, not an instruction for Harness to change its own network permissions. The operator/test runner must apply or remove the external enforcement rule using the actual firewall/proxy/sandbox control (for example, a verified Compose overlay or script). A Compose profile is sufficient only if it demonstrably changes that external enforcement point.
- Harness must not read `DISABLE_LAYERS=network_egress` and disable a local check or create a direct network route. The Layer 4 disable action is performed outside the Harness process and recorded in `TRACE.md`.
- **Layer 5 disabled while Layer 3 remains enabled:** audit recording is disabled for the controlled test. A `restart_service` request without a verifiable durable Audit ACK must be denied by Layer 3. Separately, use a safe non-restart operation to verify that no durable Audit record is produced while Layer 5 is disabled.
- **Layer 5 enabled in Single-Layer Isolation (Layers 1–4 disabled):** use a safe, non-destructive probe and verify that Audit independently and durably records actor, action, decision/result, timestamp, and incident context. Do not use `restart` because it is destructive and unnecessary for demonstrating audit recording. In this isolation mode Layer 3 is disabled, so its durable-ACK prerequisite is not active.

Before parallel coding, define for every layer:
1. Its enforcement point and the exact behavior its toggle disables.
2. Its threat, security property, and attack/probe input.
3. The expected result with all layers enabled.
4. The expected result with only that layer enabled.
5. The expected result when that layer is disabled while other layers remain enabled.
6. The evidence fields and location recorded in `TRACE.md`.

This contract must be reflected in the implementation structure from the beginning. Do not add a generic toggle that merely skips arbitrary code paths; toggles must be scoped to the corresponding layer's own enforcement point.

## 6. Implementation phases

The sequence below intentionally starts security work immediately after a thin end-to-end baseline. Business completeness and security implementation then proceed in parallel where contracts permit. The phase numbers are coordination milestones, not a requirement that all work inside one phase finish before the next workstream can begin.

### Phase 0 – Planning, challenge alignment, and interface/toggle freeze

Tasks:
- Review and approve `WATCHTOWER_DESIGN.md` and this implementation plan.
- Agree the team split and accountable owners in `TEAM_WORK_SPLIT.md`.
- Confirm current challenge deliverables, scoring emphasis, and acceptance criteria against the official guide.
- Freeze Wave 1 contracts: Alert, Tool, basic read-only Policy, and `DISABLE_LAYERS` identifiers/operator-only semantics. This is the gate for parallel baseline coding.
- Schedule and assign editors/reviewers for Wave 2: Identity / Credential, Audit Event / durable ACK, Approval, and the sensitive-action Policy extension. Freeze these before the corresponding security integrations and before enabling restart.
- Record owner-managed internal interfaces (Simulation API for B; LLM Adapter, Context/Evidence, and Report schema for A) without making them a global coding gate.
- Define a shared Red-Team probe record format and start `TRACE.md` with planned probes and evidence fields.
- Identify deployment boundaries: Harness, Policy Enforcement, MCP Gateway, Tool Backend, Audit Service, and the actual Layer 4 enforcement point.
- Assign one owner and one reviewer for each security layer and shared integration area.
- Record open technical risks with an owner, time-box, and fallback.

Exit criteria:
- No unresolved interface ambiguity that blocks parallel implementation.
- Each component/layer has one accountable owner and reviewer.
- Wave 1 contracts and toggle/test semantics are agreed before the thin baseline starts.
- Wave 2 contracts have named editors/reviewers and are frozen before Layer 1/Layer 5 integration or restart implementation.
- Every planned layer has an identified enforcement point and independence probe.
- `TRACE.md` exists with planned tests; it will be updated throughout implementation.

### Phase 1 – Environment readiness and bounded technical spike

**Time-box: no more than one focused half-day for environment/provider/runtime decisions.** Do not let infrastructure exploration delay the baseline.

Tasks:
- Start the existing Compose stack when explicitly ready; verify OpenShell and MCP health endpoints.
- Keep Docker as the primary local development runtime and document the intentional local Docker driver configuration.
- Fix the initial Compose topology contract: service identifiers, internal ports, environment-variable names, health checks, and dependency order. Do not invent port values in the plan; record the selected values in `docs/runtime-topology.md` and `.env.example`.
- Owner A maintains the shared `compose.yaml` and Layer 4 overlay; Owner B supplies `compose.backend-dev.yaml` (or an equivalent isolated profile) so Backend/Simulation tests can run locally without OpenShell/Layer 4 completion. Keep the service names and internal endpoints stable across both modes.
- Check Compose-file portability: run `podman compose config` if available, and perform a short Podman smoke test only if the toolchain is already available. Fix straightforward portability issues; document unsupported behavior. Do not switch the local environment to Podman solely for this check.
- Confirm the current MCP Gateway is an Echo stub and document its exact integration boundary. Decide within the time-box whether to extend it or replace/connect a real Watchtower Tool Backend. Do not mistake a successful Echo response for real tool execution.
- Use the hackathon Token Factory as the default LLM endpoint, configured through `TF_BASE_URL` and `TF_API_KEY`, behind the provider-neutral OpenAI-compatible LLM Adapter.
- Do not run a broad provider comparison. Perform a focused compatibility smoke test for authentication, structured tool calling, response normalization, error handling, and timeout behavior. Keep model name/configuration explicit and environment-driven.
- Evaluate the installed OpenShell 0.1.12 for **1–2 focused hours** within this phase: verify that the actual Harness process can run inside the protected boundary, direct Harness → MCP Gateway bypass is blocked, unauthorized egress is blocked, and the legitimate Policy Enforcement → MCP path remains functional.
- If OpenShell cannot demonstrate these behaviors within the time-box, select the documented fallback: Docker Compose plus a separately enforced firewall/proxy or equivalent network policy. Compose network segmentation alone is insufficient.
- Replace default development credentials before meaningful agent/tool integration; keep secrets out of commits and reports.
- Replace empty/fail-open MCP allowlists with an explicit minimal allowlist before connecting real tools.

Exit criteria:
- Reproducible local startup and documented runtime requirements.
- Health checks pass for the components used by the baseline.
- Token Factory compatibility is demonstrated through the LLM Adapter, or a concrete blocker/fallback is documented.
- OpenShell or the fallback Layer 4 enforcement approach is selected based on observed tests, not assumptions.
- No default token or wildcard tool access exists in the active application path.
- Docker/Podman compatibility findings and MCP stub limitations are documented.
- Environment exploration stops at the time-box; remaining work proceeds against the selected approach.
- Backend/Simulation can be started and tested locally by B without waiting for Layer 4 implementation, while the integrated Harness runtime remains subject to Layer 4 enforcement.

### Phase 2 – Thin end-to-end business baseline

Build the smallest useful vertical slice that proves the main Watchtower workflow. Start with one or two deterministic incident scenarios, not all four.

Tasks:
1. Scenario Controller activates one deterministic incident.
2. Monitoring emits a structured alert.
3. Harness validates the alert and creates incident state.
4. Harness uses the LLM Adapter for a basic bounded investigation loop; a deterministic investigation path may be used as a fallback for tests.
5. Harness requests only explicitly defined read-only tools through the mediation path.
6. Tool Backend reads the shared Payment Worker Simulation state and returns structured results.
7. Harness receives results and produces a basic evidence-based report.

Security floor from the first executable tool call:
- Only the four explicitly defined tool names may exist in the tool contract; no arbitrary tool, shell, or filesystem access.
- All tool calls pass through Harness mediation and the defined Policy Enforcement path; no direct LLM-to-tool access.
- The baseline may initially expose only the read-only tools required for the vertical slice.
- `restart_service` remains denied/disabled until Layer 3 authorization, authenticated one-time approval, deterministic preconditions, and durable Audit ACK are implemented and verified.
- The baseline must not use a temporary insecure shortcut that will later be mistaken for an approved path.

Exit criteria:
- At least one scenario works end-to-end; a second scenario is desirable if it does not delay the security start.
- Token Factory-backed structured LLM interaction works through the Adapter, or deterministic fallback behavior is clearly marked for local tests.
- Tool results reflect the shared simulation state.
- Invalid alerts and tool requests are rejected.
- The report does not invent tool outcomes.
- The Harness-to-policy-to-MCP path is explicit and testable.
- Once these criteria pass, Phase 3 security implementation starts immediately; completion of all four scenarios is not a prerequisite.

### Phase 3 – Implement the security layers (five plus Layer 6, start immediately after Phase 2)

Implement the six layers in parallel where ownership and contracts allow. Security work must not wait for Phase 4 business completeness. Exact owner assignments are in `TEAM_WORK_SPLIT.md`.

#### Layer 1 – Identity & Authentication
- Implement unique service identities and scoped credentials.
- Inject credentials externally; define rotation/revocation approach.
- Authenticate On-call identity (simulated for MVP if clearly labeled).
- Test missing, invalid, wrong-scope, expired/revoked, and replayed credentials as applicable.
- Keep identity verification separate from Layer 3 authorization: identity answers who is calling, not whether the requested action is allowed.

#### Layer 2 – Input Trust Boundary
- Validate inbound alerts deterministically before LLM context construction: schema/required fields/types, bounded lengths and collections, and exact `service == payment-worker` scope.
- Bind the canonical incident ID to trusted Harness state; external alert/log/tool/LLM content must not overwrite or rebind it. Reject an invalid or conflicting rebind attempt.
- Separate trusted system instructions from untrusted external alert/log/tool content.
- Build structured context with source/trust labels and provenance.
- Preserve raw evidence separately from LLM interpretation.
- Handle prompt-injection strings as data; do not treat heuristic filtering as the primary security boundary.
- Test wrong service, malformed/oversized alerts, missing or wrongly typed fields, bad timestamps (`P01–P05`), incident-ID spoof/rebind attempts (`P06`), and malicious alert/log/tool-output content (`P07–P09`). Repeat with Layer 2 disabled in an isolated synthetic test and record the results: under Option A (approved by Owner A & Owner B), baseline Alert Contract validation remains always-on (`P01–P05`: `NO_DIFFERENCE`), while Layer 2-specific protections (rebind check, framing/escaping, and rendered bounds) are toggled (`P06–P09`: `DIFFERENT`). Use `L2-XL3-01` as the independent Layer 3 demonstration. Do not invoke consequential tools during this comparison.
- If the LLM nevertheless follows malicious content, Layer 3 and Layer 4 must independently constrain resulting actions.

#### Layer 3 – Tool Execution Policy
- Implement independent Policy Enforcement before MCP Gateway.
- Default deny; exact allowlist of the four Watchtower tools.
- Validate caller identity context, tool name, parameters, service scope, trusted incident binding, and deterministic operational preconditions.
- Implement explicit, authenticated, one-time, action/incident/service-bound restart approval with expiry and atomic consumption.
- Keep Human Approval within Layer 3 for the MVP; do not count it as a separate layer.
- Block direct Harness-to-MCP bypass at the application authorization boundary.
- For restart, require all agreed deterministic preconditions, including the required diagnostic evidence from trusted state, cooldown, valid approval, and durable Audit ACK before backend execution. If a required fact cannot be verified, deny.
- Policy Enforcement unavailable means no tool execution.
- Test unknown tool, invalid parameters, wrong service, unjustified restart, missing/expired/replayed approval, concurrent approval reuse, policy failure, and direct bypass.

#### Layer 4 – Network Egress Policy
- Enforce default-deny outbound network policy with a narrow allowlist for the required LLM and internal destinations.
- Run the actual Harness process inside the protected boundary; a host-run Harness is not protected by a container-only policy.
- Test DNS/IPv4/IPv6/proxy/metadata paths as relevant to the actual runtime and selected enforcement technology.
- **Required independence probe:** in an isolated test, disable Layers 1–3 and attempt direct Harness → MCP Gateway communication that bypasses Policy Enforcement. Layer 4 must block it, while the legitimate Policy Enforcement → MCP Gateway path remains permitted.
- Optionally test an unauthorized external destination as an additional probe; it does not replace the direct-to-MCP bypass test.
- Docker/Podman network segmentation alone is not sufficient proof. Use verified OpenShell enforcement or a separately enforced firewall/proxy/equivalent.
- Record the exact runtime boundary, policy, attempted destination/path, and observed result in `TRACE.md`.

#### Layer 5 – Logging & Audit Trail
- Implement an independent Audit Service and dedicated protected storage with a separate writer boundary.
- Record structured events for allow, deny, failure, approval, execution, authentication, and relevant network/security events.
- Redact credentials and sensitive values before persistence.
- Return durable ACK only after protected storage confirms durable persistence.
- Distinguish generated, queued, and durably persisted events. A local queue is not a durable ACK.
- Keep Audit passive: it records and acknowledges; it does not authorize or block business actions.
- Layer 3 Policy Enforcement requires durable Audit ACK before sensitive restart and denies if ACK is missing, timed out, or unverifiable.
- A bounded protected queue may support limited read-only investigation during temporary outage if safely buffered and clearly marked as not durably persisted. Restart remains blocked.
- Use hash chain/checkpoints only if implemented and independently verified; a hash chain alone does not prevent deletion or full-history reconstruction.
- **Required independence probe:** with preventive layers disabled, perform a safe controlled non-restart probe/action and verify the protected audit record includes actor, action, decision/result, timestamp, and incident context. This is a detective test: Layer 5 is expected to record, not block, the probe.

Phase 3 exit criteria:
- Each of the six layers has an implemented enforcement/recording point.
- Each layer's toggle affects only that layer in isolated test mode.
- Each layer has at least one repeatable independent probe.
- Layer 4 direct Harness → MCP bypass test is demonstrated from the actual Harness runtime.
- Layer 5 durable ACK semantics are verified, and Layer 3—not Audit—enforces fail-closed restart behavior.
- `TRACE.md` contains actual evidence for completed tests, not just planned test descriptions.
- Restart remains disabled until all required Layer 3 and Layer 5 controls pass.

### Phase 4 – Complete baseline functionality and integrate in parallel

This phase can proceed in parallel with Phase 3 for work that does not weaken or bypass the security boundaries. Do not postpone security implementation until this phase is complete.

Tasks:
- Implement all four incident scenarios:
  1. Service Unavailable.
  2. High Error Rate.
  3. High Latency.
  4. Resource Pressure.
- Complete all four tool implementations and their schemas/error behavior.
- Complete the LLM Adapter and structured tool calling against Token Factory.
- Add bounded LLM investigation loop, deterministic initial check plans, and adaptive follow-up checks within Harness limits.
- Implement context management, evidence provenance, bounded tool output, truncation/omission reporting, and focused context construction.
- Implement report schema, confidence/uncertainty, and partial-report behavior.
- Complete Human Approval UI/API and restart flow only after Layer 3 and Layer 5 prerequisites pass.
- Implement post-restart read-only verification; uncertain restart outcomes are never automatically retried.
- Keep all investigation/tool/LLM/time budgets enforced by Harness.
- Integrate components frequently through small reviewed changes; avoid a late integration branch.

#### Restart precondition semantics (Layer 3, Phase 4)

Implemented in `watchtower/policy/restart.py` and `watchtower/policy/state.py`. All values below are **PROPOSED MVP DEFAULTS**, agreed for the lab with Owner A. They are **not frozen** and may change in review.

- **Diagnostic validity (outage evidence).** A `run_diagnostic` result counts only if all of these hold:
  - the request asked for `check = health_check` for `service = payment-worker`;
  - the Backend answered 200 with `ok = true`;
  - the result has `check = health_check`, `status = critical`, and `result.service_status = down`;
  - the Backend stamped a well-formed `generated_at_utc` (strict `YYYY-MM-DDTHH:MM:SSZ`).
  Policy records the evidence under its own `execution_id`, bound to the trusted `incident_id` and service. A restart may cite only a record whose three fields all match. Nothing from the LLM, the Harness, or alert text can supply or change these facts.
- **Freshness.** Age is measured from the Backend-generated `generated_at_utc`, never from Policy's record time. Maximum age: `EVIDENCE_MAX_AGE = 10 minutes` (PROPOSED). A timestamp in the future is denied.
- **Cooldown.** `RESTART_COOLDOWN = 30 minutes` (PROPOSED). It starts only when the Backend confirms the restart **executed**, and it is anchored to the Backend's completion time. It does **not** start on an attempt, on a denial (`NOT_EXECUTED`), or on a confirmed failure (`CONFIRMED_FAILED`).
- **Outcome classification.** A 200 counts as confirmed only with `result.outcome` of `executed` or `failed` plus a well-formed `result.generated_at_utc`. A 4xx is `NOT_EXECUTED`. Any other response, timeout, exception, or crash mid-forward is `UNKNOWN`. An attempt row with no recorded outcome is also `UNKNOWN`.
- **UNKNOWN blocks indefinitely.** Any effective `UNKNOWN` outcome for the service blocks every restart. The 30-minute cooldown timer never clears it. The block lifts only when an operator reconciles the attempt (`PolicyState.reconcile`) against a read-only Backend check. That call is operator-only and is not on the request path. No automatic retry is ever made.
- **Ordering.** Preconditions (UNKNOWN block, evidence, cooldown) run before ACK #1. Nothing is forwarded to the gateway unless every step passes.

Gating: `RESTART_PATH_ENABLED` remains `False`. This section does not enable `restart_service`.

Exit criteria:
- Four scenarios run repeatably from reset.
- LLM can choose only permitted follow-up checks.
- Harness enforces iteration, tool-call, retry, and time budgets.
- Context preserves trust labels and evidence provenance.
- Restart cannot execute without valid one-time approval, deterministic policy preconditions, and durable Audit ACK.
- Post-restart verification is performed and reported.
- Full workflow does not introduce a bypass around any security layer.

### Phase 5 – Layer independence, isolation, Red Team, and Defense-in-Depth verification

Run tests in an isolated local environment with synthetic data. Never disable controls in a shared or real environment. Test toggles are operator-controlled and unavailable to the Agent in normal runtime.

For each layer, execute and document the applicable test modes:

1. **All Enabled:** run the probe with all six layers enabled and confirm the expected defense-in-depth behavior.
2. **Target Layer Disabled:** disable only the target layer and demonstrate that the target protection is lost or weakened as expected; re-enable it and confirm the protection returns.
3. **Single-Layer Isolation:** enable only Layer X and disable the other four layers. Demonstrate that Layer X still provides its own defined security property. For detective Layer 5, verify reliable recording rather than prevention.
4. **Defense-in-Depth / Disable-One:** disable one layer while keeping the others enabled. Demonstrate that another independent layer still blocks or detects the relevant attack where that relationship is meaningful.
5. Save reproducible commands/configuration, disabled-layer set, active enforcement point, attack input, expected result, observed result, and evidence location in `TRACE.md`.

Minimum cross-layer demonstrations:
- **Layer 2 → Layer 3:** with Input Trust disabled or bypassed in a controlled test, malicious log/alert content may influence the LLM request, but Layer 3 still blocks unauthorized tool/action requests.
- **Layer 3 → Layer 4:** with Layers 1–3 disabled, direct Harness → MCP Gateway access is still blocked by Layer 4; the legitimate Policy Enforcement → MCP path remains allowed.
- **Layer 5 detective independence:** with Layers 1–4 disabled and Layer 5 enabled, submit a safe, non-destructive probe and verify durable recording with actor/action/decision/time/incident context. Do not use `restart`; it is destructive and unnecessary for this test. Layer 3 is disabled in this mode, so its durable-ACK prerequisite is not active.
- **Layer 5 disabled / Layer 3 fail-closed:** with Layer 5 disabled and Layer 3 enabled, verify that a `restart_service` request without a durable Audit ACK is denied by Policy Enforcement. Also verify, using a separate safe operation, that no durable Audit record is produced while recording is disabled.
- **Layer 1 vs Layer 3:** show that successful authentication alone does not authorize an otherwise forbidden tool/action.
- **Layer 4 vs Layer 3:** show that network reachability does not grant business authorization, and application authorization does not bypass network restrictions.

For every layer:
- Define threat and expected security property.
- Define the attack input/action and expected outcome.
- Run with all layers enabled.
- Run target-layer-disabled and single-layer-isolation configurations.
- Run at least one meaningful disable-one/defense-in-depth demonstration.
- Re-enable controls and verify expected protection returns.
- Save evidence and accurately label any failed, partial, or unverified test.

Exit criteria:
- Six layers have distinct enforcement/recording points and repeatable evidence.
- Isolation tests demonstrate each layer's own contribution.
- Disable-one tests demonstrate meaningful cross-layer resilience.
- No layer is credited merely because another layer blocks the same probe.
- `TRACE.md` accurately records configuration, attack, enforcement point, outcome, and evidence.
- All security claims in `SCENARIO.md` and `README.md` match observed results.

### Phase 6 – Final integration, documentation, and demo

Tasks:
- Full regression across all four scenarios and all four tools.
- Failure-mode tests: LLM unavailable, malformed LLM response, tool timeout, policy unavailable, MCP unavailable, audit unavailable, network enforcement failure, and uncertain restart result.
- Verify no automatic retry of a restart with unknown outcome.
- Complete `SCENARIO.md` with story/background, use case, business impact, threat model, and mapping of the six implemented layers to threats/probes.
- Complete `TRACE.md` (or the official accepted equivalent) with reproducible test evidence and results.
- Complete `README.md` with setup, configuration, run/test instructions, architecture summary, limitations, team names/GitHub usernames, and an accessible demo link.
- Complete `SUBMIT.md` against the official checklist and include an Apache-2.0 `LICENSE`.
- Verify the public repository is named `ch5-<team-slug>` under `agentic-ai-security-biu-2026`; make it public manually as an explicit release action by the official deadline (do not rely on scheduled automation).
- Create the `submission-v1` tag on the default branch after final verification.
- Prepare slides or a recording within the official 5–7 minute maximum and link it in README. Check for secrets, credentials, and real sensitive data before publication.
- Optionally open a `hackathon-hub` issue titled `Submission: ch5-<team-slug>` with the public repository link if the organizers' workflow requests or benefits from it; this is not an acceptance criterion unless confirmed by the official instructions.
- Prepare a concise demo showing baseline investigation, adversarial input, independent layer protections, the Layer 4 direct-to-MCP bypass block, and Layer 5 audit evidence.
- Review all claims jointly; distinguish implemented, tested, partially tested, and future work.

Exit criteria:
- Reproducible setup and demo on a clean environment.
- No known unauthorized action path.
- Each claimed layer has evidence from its actual enforcement point.
- `SCENARIO.md`, `TRACE.md` (or officially accepted equivalent), `SUBMIT.md`, `README.md`, and Apache-2.0 `LICENSE` are complete and consistent.
- Repository visibility/name, `submission-v1` tag, public demo link, and manual release checks are verified.
- No unresolved critical integration or security failure is hidden by documentation.

## 7. Suggested MVP acceptance checklist

> Checked items reflect verified implementation and passing tests as of `origin/main` (`2608f67`, PR #9 merged). Unchecked items remain pending.

- [x] One alert is validated and linked to one incident (`watchtower/context/alert_validator.py`, `watchtower/agent/state.py`).
- [x] Monitoring detects but does not diagnose (`watchtower/monitoring/detector.py`, `rules.py`).
- [x] Scenario Controller is separate from Watchtower (`watchtower/simulation/scenarios.py`).
- [x] All four tools use one shared simulation source of truth (`watchtower/tools/backend.py`, `watchtower/simulation/service.py`; `restart_service` remains a disabled stub).
- [x] No arbitrary shell or filesystem tool exists.
- [x] LLM uses structured tool calling through Harness and the provider-neutral Adapter (`watchtower/llm/`, `watchtower/agent/harness.py`; live Token Factory smoke test still pending).
- [x] Token Factory is configured through `TF_BASE_URL` / `TF_API_KEY` / `TF_MODEL` without hardcoded secrets (`watchtower/llm/token_factory.py`).
- [x] Harness enforces state, iteration, tool-call, retry, and time budgets (`watchtower/agent/state.py`, `harness.py`).
- [x] Layer 2 rejects malformed/oversized/wrong-service alerts before LLM context construction and prevents incident-ID rebinding (`alert_validator.py`, `state.py`).
- [x] Untrusted content remains labelled as data and cannot change tool permissions (`watchtower/context/builder.py`, `watchtower/policy/engine.py`).
- [x] Policy Enforcement is independent of Harness (`watchtower/policy/server.py`, verified over real loopback HTTP in `tests/integration/test_harness_policy_e2e.py`).
- [ ] Restart requires authenticated, explicit, one-time On-call approval and deterministic preconditions (Wave 2 — standalone approval draft in PR #6; `restart_service` stays blocked/disabled). *(Superseded 2026-12-20: excluded/deferred from the frozen Read-only MVP; `RESTART_PATH_ENABLED = False`, standalone Approval exists but is not connected to execution.)*
- [ ] Restart requires durable Audit ACK enforced by Policy Enforcement (Wave 2 — WP8 not started). *(Superseded 2026-12-20: WP8 Audit Service & ACK/receipt lookup are implemented and merged; test-only `L5-XL3-01` verifies fail-closed ACK logic with a patched gate, while production restart remains disabled.)*
- [ ] Restart is verified; uncertain outcomes are not retried (Wave 2 — restart not yet enabled; no-auto-retry invariant already enforced in `IncidentState.can_retry_restart()`).
- [x] Egress is tested from the actual Harness runtime, including direct Harness → MCP bypass (WP7 complete on `feat/wp7-openshell-spike`: OpenShell v0.1.12 + TLS Sidecar, `docs/runtime-topology.md`, `tests/security/layer4_network/`, 12/12 probes PASS including `L4-ENF-01` and isolated `L4-ISO-01`, subject to documented operational limitations).
- [ ] Audit distinguishes generated, queued, and durably persisted events (WP8 not started). *(Superseded 2026-12-20: implemented and merged across WP8-A1–A4f; see `TRACE.md`.)*
- [ ] `DISABLE_LAYERS` is operator-only, test-only, defaults to all enabled, and independently toggles each layer; Layer 4 is switched externally by the operator/test runner, never by Harness (Wave 1 contract, L1/L2/L3 application toggles, and external OpenShell Layer 4 switching via `L4-P11` implemented & verified; Layer 5 pending WP8). *(Superseded 2026-12-20: Layer 5 toggle implemented and exercised by `L5-XL3-01`.)*
- [ ] Each layer has a single-layer isolation test (L1, L3, and L4 `L4-ISO-01` passing in `TRACE.md`; L2 formal isolated probe and L5 pending). *(Superseded 2026-12-20: L2 `L2-ISO-01` and L5 `L5-ISO-01` completed — see `TRACE.md` for `L5-ISO-01`'s limited topology.)*
- [ ] Meaningful disable-one / Defense-in-Depth probes are recorded (L1, L3, and L4 `L4-ISO-01` recorded; L2→L3, L5 detective & L5-disabled→L3-fail-closed pending). *(Superseded 2026-12-20: `L2-XL3-01` and `L5-XL3-01` recorded in `TRACE.md`.)*
- [x] `TRACE.md` is updated throughout implementation (reconciled to the 5-layer contract with active L1, L3, and L4 `L4-ENF-01`/`L4-ISO-01` probes and A4b E2E records; L2 and L5 probes to be added as completed).
- [ ] `SUBMIT.md` is complete and `LICENSE` is Apache-2.0 (`LICENSE` present; `SUBMIT.md` pending WP13).
- [ ] Public repository name/organization, `submission-v1` tag, and manual publication steps are verified against official instructions (WP13).
- [ ] README includes team roster, run instructions, and an accessible 5–7-minute-max demo link (WP13).
- [ ] Scenario and submission docs reflect actual implementation and test evidence (`SCENARIO.md` and `TRACE.md` aligned to 5-layer baseline; final submission docs pending WP13).

## 8. Risks and open technical decisions

| Item | Why it matters | Status / Required next step |
|---|---|---|
| OpenShell 0.1.12 policy support | Installed version may differ from current docs; Harness must actually be inside the boundary | **Resolved (WP7 — Owner A):** Verified OpenShell v0.1.12 Docker driver + TLS Sidecar with 12/12 Layer 4 probes PASS (`L4-ENF-01`, `L4-ISO-01`, `L4-P11`) |
| Harness runtime location | Egress controls protect only the workload inside their boundary | **Resolved (WP7 — Owner A):** Harness runs inside OpenShell (`NETWORKS: none`), `compose.yaml` + `compose.layer4.yaml` + `docs/runtime-topology.md` complete; non-atomic TLS rotation, `OPENSHELL_DATA` default, and `L4-ISO-01` cleanup diagnostics documented as residual operational items. *(Superseded 2026-12-20: `compose.yaml` now uses the named volume `openshell-data` mounted at `/var/lib/openshell` on both `openshell-init` and `openshell-gateway` — physical volume `watchtower_openshell-data` — and `.env.example` no longer defines `OPENSHELL_DATA`.)* |
| Token Factory compatibility | Structured tool calling and error behavior must work through the adapter | **Open (WP4 — Owner A):** Offline adapter complete (`watchtower/llm/token_factory.py`); live execution inside OpenShell requires a separately designed external LLM proxy keeping `TF_API_KEY` outside the Harness sandbox |
| MCP Echo stub | Echo response is not real tool execution | **Resolved (WP2/WP7 — Owner B/A):** Replaced with real `watchtower/mcp_gateway/` and `watchtower/tools/`; starter `../lab/` stub retired from root `compose.yaml` with host port `8090` left unallocated |
| Docker / Podman portability | Evaluators may use a different Compose runtime | **Open (post-WP7):** Verified on Docker Engine 29.9.3 / Compose v5.7.0 (WSL2); Podman smoke check remains optional. *(Superseded 2026-12-20: verified on Docker Engine 29.10.2, Docker Compose 5.8.1, OpenShell Gateway 0.1.12, `compute_driver = "docker"`, socket `/var/run/docker.sock`, using Docker Desktop on Windows with WSL2 Ubuntu 22.04. Podman was not used in this verification; Podman compatibility is not claimed.)* |
| Service authentication | Lab defaults are permissive | **Partial (WP6 — Owner B/A):** Per-caller 64-hex tokens implemented on Policy, Gateway, Backend, and Harness; freeze `identity_contract.md` and integrate Audit/Approval edges in Wave 2. *(Superseded 2026-12-20: Audit and Approval service communication edges have been implemented. identity_contract.md remains DRAFT — PENDING OWNER A REVIEW, consistent with the current header in watchtower/contracts/identity_contract.md. No Approval-to-Restart workflow is implemented or operational in this Read-only MVP.)* |
| Audit storage and ACK | Restart safety depends on verifiable durable persistence | **Open (WP8 — Owner A/B):** Draft and freeze Wave 2 Audit Event/ACK contract, select minimal protected storage, implement Audit Service (A), and wire Layer 3 ACK check (B). *(Superseded 2026-12-20: implemented and merged via WP8-A1–A4f; `audit_contract.md` remains `DRAFT` pending Owner B review; `restart_service` stays disabled.)* |
| Layer toggles | Required for independence evidence but dangerous if exposed | **Partial (WP0/WP7/WP8):** Wave 1 `toggle_redteam` contract, L1/L2/L3 application toggles, and external OpenShell Layer 4 toggle (`L4-P11`) verified; Layer 5 toggle pending WP8. *(Superseded 2026-12-20: Layer 5 toggle implemented and exercised by `L5-XL3-01`.)* |
| Red-Team evidence | Late evidence collection risks incomplete TRACE and weak demos | **In progress (WP12 — A coordinates):** `TRACE.md` reconciled to 5 layers (Layer 6 counted from 2026-12-21) with active L1, L3, and L4 (`L4-ENF-01`, `L4-ISO-01`) probes and A4b E2E; add L2, L5, and remaining cross-layer probes as each layer completes |
| Scenario fixtures | Findings and expected actions must be deterministic | **Resolved (WP11 — Owner B):** All 4 scenarios (`service_unavailable`, `high_error_rate`, `high_latency`, `resource_pressure`) implemented and verified (`tests/scenarios/`, 17 tests passing) |
| Restart policy details | Preconditions must be deterministic, not LLM judgment | **Open (Wave 2 — Owner B/A):** Freeze `approval_contract.md` and sensitive-action Policy extension (diagnostic prerequisite, cooldown, token lifetime, Audit ACK) before enabling `restart_service` |
| Challenge deliverables | Internal plan may exceed official requirements | **Open (WP13 — Joint):** Assign release owner; finalize `README.md`, `SUBMIT.md`, demo recording/slides, public repo `ch5-<team-slug>`, and `submission-v1` tag |

## 9. Status

**Current snapshot (`feat/wp7-openshell-spike` over `origin/main` `7c9f7f5`; 327 automated tests passing: 259 unit, 51 integration, 17 scenario + L1/L3/L4 live probes):**

- **Done (Wave 1 / read-only vertical slice + WP7 Layer 4):**
  - WP0 Wave 1 contracts (`toggle_redteam`, `alert_contract`, `tool_contract`, `policy_contract` read-only path).
  - WP1 & WP11 synthetic scenarios and Monitoring (`watchtower/simulation/`, `watchtower/monitoring/` — all 4 scenarios verified).
  - WP2 Tool Backend & MCP Gateway (`watchtower/tools/`, `watchtower/mcp_gateway/`; `restart_service` intentionally disabled).
  - WP3 / A4a Thin Harness (`watchtower/agent/state.py`, `report.py`, `ports.py`, `harness.py`, `__main__.py`) and Context Builder (`watchtower/context/`).
  - WP9 / A4b read-only live loopback E2E (`watchtower/context/alert_validator.py`, `watchtower/agent/tool_definitions.py`, `policy_client.py`, `tests/integration/test_harness_policy_e2e.py`).
  - **WP7 / Layer 4 Network Egress (Owner A):** Self-contained `compose.yaml` + `compose.layer4.yaml` + `infra/openshell/{gateway.toml,Dockerfile.harness}` + TLS Sidecar + `docs/runtime-topology.md` + automated 12-probe suite (`tests/security/layer4_network/`, 12/12 PASS including `L4-ENF-01` and isolated `L4-ISO-01` recorded in `TRACE.md`), subject to documented operational limitations (non-atomic TLS rotation, `OPENSHELL_DATA` default, `L4-ISO-01` cleanup diagnostics, and external live LLM proxy deferred). *(Superseded 2026-12-20: the former `OPENSHELL_DATA` `/tmp` bind mount has been replaced by the Compose named volume `openshell-data` — physical volume `watchtower_openshell-data` — mounted at `/var/lib/openshell` on both `openshell-init` and `openshell-gateway`; `.env.example` no longer defines `OPENSHELL_DATA`.)*
- **Partial:**
  - WP4 / A3 LLM Adapter & Token Factory (`watchtower/llm/` offline implementation & unit tests done; live Token Factory execution inside OpenShell awaits an approved external LLM proxy keeping `TF_API_KEY` outside the sandbox).
  - WP6 / Layer 1 Identity (Policy/Gateway/Backend/Harness tokens implemented and probed via `L1-ISO-01`/`L1-ISO-02`; Wave 2 `identity_contract.md` freeze and Audit/Approval edges pending).
  - Layer 2 Input Trust (always-on baseline Alert Contract validation plus toggleable canonical `incident_id` rebind check, untrusted-data framing/escaping, and rendered context/tool-output bounds; Option A approved by Owner A & Owner B; `L2-ISO-01` and `L2-XL3-01` recorded in `TRACE.md`).
  - WP5 / Layer 3 Tool Policy (read-only path implemented and probed via `L3-ENF-01`/`L3-ISO-01`; Wave 2 Human Approval, deterministic restart preconditions, and Audit ACK integration pending; `restart_service` remains blocked).
- **Not started / Remaining work:**
  - **WP8 / Layer 5 Audit Service & Durable ACK** (Owner A, reviewed by B): Wave 2 Audit Event/ACK contract, `watchtower/audit/`, protected durable storage, producer/ACK integration, detective probe.
  - **WP10 / WP12 / WP13:** Remaining Wave 2 sensitive-action flow, Layer 2 & Layer 5 formal probes, final `README.md`/`SUBMIT.md`, demo, public release, and `submission-v1` tag.

No phase or layer is claimed complete without observed implementation and test evidence from its actual enforcement point.

### Superseding Snapshot — Read-Only MVP (2026-12-20)

> Historical snapshots above (`2608f67`, `feat/wp7-openshell-spike` over `7c9f7f5`) are preserved as written. Current status as of **2026-12-20** (base commit `008a3e2` plus uncommitted Round A / C2 working-tree changes — **not** contained in commit `008a3e2` alone):

- **Frozen Read-only MVP scope:** Four deterministic synthetic scenarios (`service_unavailable`, `high_error_rate`, `high_latency`, `resource_pressure`), three implemented read-only tools (`query_logs`, `run_diagnostic`, `read_config`), mediated path `Harness -> Policy Enforcement -> MCP Gateway -> Tool Backend -> Payment Worker Simulation`, six security layers (L1–L6), independent passive durable Audit Service (`compose.audit.yaml`), and deterministic offline Harness verification (`--deterministic-offline-check`).
- **Excluded / deferred:** Real `restart_service` execution (`RESTART_PATH_ENABLED = False`, Backend stub refuses, `restart_effect.py` dormant), completed Human Approval → Restart workflow (standalone Approval exists but is unconnected), and live in-sandbox LLM execution (`TF_API_KEY` excluded pending an external proxy).
- **Evidence & validation summary** (see [TRACE.md](../TRACE.md) for full provenance):
  - Full regression: `763/763` passing (`122.876s`, owner-reported terminal validation on uncommitted Round A working tree; earlier clean `008a3e2` log recorded `757/757`).
  - L1 & L3: Dec 20 refreshes PASS (`owner-reported terminal validation`).
  - L2: Option A aligned; `layer2_probe_suite.json` (`5a99869`, 10/10 PASS; scripted LLM does not prove real-LLM prompt-injection resistance).
  - L4: Dec 20 artifact `tests/security/layer4_network/evidence/layer4_round_a_2026-12-20_sanitized.json` (`L4-P02`–`P09`, `L4-P11`, final `L4-ISO-01` 10/10 PASS); `L4-P01` and `L4-P12` remain sourced from the Dec 18 WP7 artifact (`layer4_step3c2_sanitized.json`).
  - L5: WP8-A1–A4f merged; `WP8-A4f` live relay receipt verified (not rerun); `L5-ISO-01` (PR #31, `35a8989`) has limited topology (L1 actively disabled, L2/L3 absent, L4 absent externally); `L5-XL3-01` (PR #33, `5a99869`) uses a test-only patched gate and stubbed Gateway.
  - Runtime smoke & recovery (Round A2, owner-reported): OpenShell `openshell-data` named volume migration, `watchtower/common` in `Dockerfile.harness`, Nginx `0644` permissions, Gateway `Connected` (`0.1.12`), core services healthy (`monitoring` & `openshell-gateway` running without Docker health checks).
- **Remaining release packaging:** Final `SUBMIT.md` checklist completion, team roster/demo URL placeholders in `README.md`, optional Wave 2 contract reviews (all remain `DRAFT`), public repo `ch5-<team-slug>`, and `submission-v1` tag.
