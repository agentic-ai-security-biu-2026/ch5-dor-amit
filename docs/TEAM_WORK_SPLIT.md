# Watchtower – Team Work Split

**Status:** Working ownership baseline; Owner A/B are role aliases to map to the two contributors  
**Team:** Two contributors sharing the Challenge #5 repository  
**Depends on:** `WATCHTOWER_DESIGN.md` and `IMPLEMENTATION_PLAN.md`

> Owner A and Owner B are role aliases; record which contributor fills each alias at kickoff. The assignments below are the recommended working split. Both contributors retain joint review of architecture and security boundaries. Ownership includes implementation, tests, documentation, and integration—not exclusive authority over architectural decisions.

## 1. Collaboration goals

- Work in parallel without editing the same files unnecessarily.
- Keep one accountable owner per component.
- Freeze cross-team contracts in two waves; do not block coding on owner-internal module contracts.
- Review security boundaries jointly.
- Integrate frequently through small pull requests.
- Avoid long-lived branches and late integration.

## 2. Proposed ownership split

### Owner A – Agent, LLM, and investigation workflow

Primary responsibility:
- Watchtower Harness and investigation loop.
- LLM Adapter and provider integration.
- Context Builder and trust-labelled model context.
- Agent State and investigation workflow.
- System Instructions.
- Layer 2 – Input Trust Boundary implementation within the Agent/context path.
- Final report generation and validation.
- Harness-side audit event production using the shared Audit Contract.
- Primary ownership of Layer 4 – Network Egress and verification that the actual Harness runtime is inside its enforcement boundary.
- Primary ownership of Layer 5 – Audit Service and protected storage, including durable persistence/ACK implementation.
- Primary ownership of the shared Compose topology, runtime integration, and Layer 4 infrastructure (`infra/`, `compose.yaml`, and `compose.layer4.yaml`).
- Lead the Red-Team test harness and `TRACE.md` evidence structure; individual layer owners still implement and run their own probes.

Expected deliverables:
- Alert-to-investigation flow.
- Structured LLM tool calling.
- Bounded iteration, tool-call, retry, and timeout handling.
- Focused context construction and evidence provenance.
- Structured findings and report.
- Prompt-injection and deterministic Layer 2 input-validation tests at the model/context boundary.
- Layer 4 independent egress/bypass evidence and Layer 5 durable audit evidence.

### Owner B – Backend, simulation, and policy

Primary responsibility:
- Payment Worker Simulation and shared state.
- Monitoring System and Scenario Controller.
- Tool Backend and four tool implementations.
- MCP Gateway integration.
- Policy Enforcement.
- Human Approval flow for restart.
- Layer 3 – Tool Execution Policy.
- Primary ownership of Layer 1 – Identity & Authentication, including the identity inventory and service-side credential validation, subject to the shared Identity Contract. A owns Harness-side credential consumption/integration.
- Backend-side event production for Audit using the shared Audit Contract; A owns the separate Audit Service/storage and B owns the source-side integration in Backend/Policy components.
- The isolated Backend/Simulation development Compose override (`compose.backend-dev.yaml`) so B can test without waiting for Layer 4.
- Keeping the Tool Backend + Payment Worker Simulation co-located if useful, without weakening the separate MCP Gateway and Policy Enforcement boundaries.

Expected deliverables:
- Deterministic scenario activation/reset.
- Structured alerts from Monitoring.
- Four tool implementations with schemas and error behavior.
- Independent Policy Enforcement path.
- Restart approval verification and one-time consumption.
- Backend and policy tests, including bypass and unauthorized-call tests.

### Cross-cutting ownership

The cross-cutting areas have a proposed primary owner and reviewer so they do not remain unassigned:

| Area | Primary owner | Reviewer | Notes |
|---|---|---|---|
| Layer 1 – Identity & Authentication | **B** | A | B owns identity inventory and service-side validation; A integrates Harness credentials. Both follow the shared Identity Contract. |
| Layer 4 – Network Egress / OpenShell or fallback | **A** | B | A owns the external network enforcement point and proves the actual Harness → MCP bypass is blocked while the legitimate Policy Enforcement → MCP path works. The operator/test runner, not Harness, controls layer disable. |
| Layer 5 – Audit Service and protected storage | **A** | B | A owns the separate Audit process/storage and durable ACK. B integrates event production in Policy/Backend and consumes the ACK in Layer 3 before restart. |
| Runtime topology / Compose integration | **A** | B | A owns shared service names/topology and Layer 4 wiring. B owns `compose.backend-dev.yaml` for independent local Backend/Simulation testing. |
| Shared contracts | Joint approval; one editor per contract | Other contributor | Contract editors and the two-wave freeze schedule are defined in Section 4. |
| Red-team test harness and `TRACE.md` | **A lead** | B | A owns operator-only test orchestration and evidence format; each layer owner supplies/runs the relevant probe and evidence. |
| Final demo and submission docs | Joint; one release owner assigned | Joint | Claims must match actual implementation and test evidence. |

**Workload balance:** B retains Simulation, Monitoring, Scenario Controller, Tool Backend, MCP Gateway, Policy Enforcement, Approval, and Layer 1. A owns the Agent/LLM path plus Layer 4, Layer 5, Compose topology, and Red-Team coordination. Keep Monitoring with B because it reads the B-owned Simulation state; do not split that internal state interface merely to balance task counts. To keep A's load manageable, implement Layer 5 as a minimal independent service with protected durable storage and ACK first; defer optional hash-chain/checkpoint sophistication unless time remains. Do not move half of a security boundary between owners.

## 3. Work packages and dependencies

| Work package | Primary owner | Can proceed in parallel? | Depends on |
|---|---|---|---|
| WP0 – Architecture, scope, Wave 1 contracts, and test toggles | Both | Joint gate; short | Current design and implementation plan |
| WP1 – Thin Simulation + first scenario + Monitoring slice | B | Yes, after Wave 1 | B-owned Simulation API; Wave 1 Alert contract |
| WP2 – Tool Backend + separate MCP Gateway integration | B | Partly | Wave 1 Tool contract; Simulation API; service names/topology from Phase 1 |
| WP3 – Thin Harness + investigation workflow | A | Yes, using mocks initially | Wave 1 Alert/Tool contracts; agreed runtime topology; mock Policy response where needed |
| WP4 – Token Factory Adapter + context + report | A | Yes, using mock tool results | Owner-managed A schemas; Token Factory compatibility spike |
| WP5 – Separate Policy Enforcement + approval | B | Yes | Wave 1 read-only Policy/Tool contracts; Wave 2 Identity, Approval, and Audit ACK before sensitive-action/restart path |
| WP6 – Identity / Layer 1 | B | Yes, after Wave 2 Identity contract | Identity inventory; B service validation and A Harness credential integration |
| WP7 – Layer 4 network egress / OpenShell or fallback | A | Yes, after Phase 1 topology; coordinate Harness placement | Actual Harness runtime; MCP and Policy network paths |
| WP8 – Separate Audit Service + protected storage / Layer 5 | A | Yes, after Wave 2 Audit event/ACK contract | Durable persistence semantics; event producers in A and B components |
| WP9 – Thin end-to-end read-only baseline integration | Both | Joint early milestone | Minimum WP1–WP4 interfaces; read-only Policy path from WP5; Phase 1 runtime topology decision. WP9 does **not** wait for WP7's completed Layer 4 enforcement; WP7 proceeds in parallel. |
| WP10 – Six-layer implementation and integration | Each layer owner | Partly; starts immediately after baseline | Wave 1 plus relevant Wave 2 contracts; actual runtime boundaries |
| WP11 – Complete remaining scenarios/features | A/B by component | Yes | Baseline interfaces; scenario/tool contracts |
| WP12 – Layer independence, Red Team, and evidence | Each layer owner; A coordinates | Partly | Implemented controls and operator-only toggles |
| WP13 – Final integration, documentation, and demo | Both | Shared integration | Verified implementation/results |

## 4. Interface ownership and two-wave freeze

One contributor drafts each shared contract; both review and explicitly approve it. After approval, both sides implement against the same version. Internal interfaces that remain within one owner's workstream are owned by that contributor and do not block Wave 1.

| Contract | Draft owner | Reviewer | Freeze wave |
|---|---|---|---|
| Alert Contract | B | A | **Wave 1** |
| Tool schemas and error model | B | A | **Wave 1** |
| Basic read-only Policy request/decision | B | A | **Wave 1** |
| Toggle & Red-Team (`DISABLE_LAYERS`) | A | B | **Wave 1**; includes external/operator control of Layer 4 |
| Identity / Credential Contract | B | A | **Wave 2** |
| Approval request/decision contract | B | A | **Wave 2** |
| Audit event schema and durable-ACK response | A (Audit owner) | B; Layer 3 owner specifically reviews ACK semantics | **Wave 2** |
| Sensitive-action Policy extension (restart preconditions, approval and Audit ACK) | B | A | **Wave 2** |

Owner-managed internal contracts (not Wave 1 gates): Simulation state API (B); LLM request/response and tool-call normalization (A); Context/Evidence model (A); Report schema (A). Each owner supplies a mock/fixture and documents the interface before another contributor needs it. Any later change to a cross-owner contract requires joint review, versioned updates, and coordinated tests.

**Wave 1 exit:** both contributors approve Alert, Tool, basic read-only Policy, and `DISABLE_LAYERS`. Parallel implementation can begin immediately afterward.

**Wave 2 exit:** both contributors approve Identity, Approval, Audit Event/ACK, and the sensitive-action Policy extension before Layer 1/Layer 5 integration and before implementing/enabling `restart_service`.

## 5. File and directory ownership

The layout below is the ownership guide for the proposed monorepo. Exact language-specific filenames may change after Phase 1, but ownership boundaries should remain stable.

| Area / files | Primary owner | Other contributor |
|---|---|---|
| `watchtower/agent/`, `watchtower/llm/`, `watchtower/context/` | **A** | Review; avoid direct edits without coordination |
| `watchtower/simulation/`, `watchtower/monitoring/`, `watchtower/tools/` | **B** | Review; avoid direct edits without coordination |
| `watchtower/mcp_gateway/`, `watchtower/policy/`, `watchtower/approval/` | **B** | Review security behavior |
| `watchtower/identity/` and service-side Layer 1 validation | **B** | A reviews Harness credential consumption/integration |
| `watchtower/audit/` and protected audit storage | **A** | B reviews event semantics and implements Backend/Policy event production and ACK consumption |
| `watchtower/contracts/` | One editor per contract, as in Section 4 | Joint review/approval for cross-owner contracts |
| `infra/`, `compose.yaml`, `compose.layer4.yaml`, runtime topology | **A** | B reviews and maintains backend-specific local override |
| `compose.backend-dev.yaml` | **B** | A reviews compatibility with shared service names/endpoints |
| `tests/unit/`, `tests/scenarios/` | Component owner | Other contributor reviews |
| `tests/security/layer1_identity/`, `layer3_tool_policy/` | **B** | A reviews |
| `tests/security/layer2_input_trust/`, `layer4_network/`, `layer5_audit/` | **A** | B reviews; relevant backend owners supply integration probes |
| Integration tests | Joint | Both review |
| `SCENARIO.md`, `TRACE.md`, `README.md`, `SUBMIT.md`, `LICENSE` | Joint; A coordinates `TRACE.md`; one release editor assigned | Other contributor reviews; all security claims must match observed evidence |
| Public repository visibility/name, `submission-v1` tag, and demo artifact | Joint; one release owner assigned | Other contributor verifies the manual release checklist |

Owner A may add Layer 4 wiring and the Layer 4 overlay without changing B's backend-development override. Owner B must be able to start/test Backend and Simulation locally using the stable service identifiers/endpoints agreed in Phase 1, without depending on OpenShell or completed Layer 4 enforcement. That local override is not a permitted bypass in the integrated runtime.

## 6. Git collaboration rules

1. Keep `main` as the integration branch.
2. Each contributor uses a separate feature branch, for example:
   - `feat/harness-investigation`
   - `feat/payment-worker-simulation`
   - `feat/policy-enforcement`
   - `feat/audit-service`
3. Do not commit directly to `main`.
4. Keep pull requests focused on one component or contract.
5. A PR must include:
   - Purpose and scope.
   - Files changed.
   - Contract changes, if any.
   - Tests run and results.
   - Security implications.
   - Known limitations.
6. The other contributor reviews the PR, especially shared contracts and security boundaries.
7. Run formatting, unit tests, and relevant integration tests before merging.
8. Avoid simultaneous edits to Compose files, shared schemas, and root documentation. Assign one editor at a time.
9. Rebase/merge frequently; do not let branches drift for several days.
10. Never commit `.env`, tokens, API keys, certificates, or generated sensitive state.

## 7. Integration protocol

### Before parallel coding
- Agree on language/framework and the monorepo structure. Runtime packaging is not an open monolith-vs-services choice: preserve separate Harness (inside Layer 4), Policy Enforcement, MCP Gateway, and Audit Service boundaries.
- Freeze **Wave 1 only**: Alert, Tool, basic read-only Policy, and operator-controlled `DISABLE_LAYERS`.
- Confirm the A/B role mapping and ownership in Sections 2 and 5.
- During Phase 1, agree shared Compose service names, internal ports, environment-variable names, health checks, and local startup commands. A owns shared topology; B owns the backend development override.
- Name the Wave 2 editors/reviewers and a short deadline; Wave 2 consists of Identity, Approval, Audit Event/ACK, and restart-specific Policy semantics.
- Agree what is mocked during the thin baseline; `restart_service` remains unavailable/denied until Wave 2 and all Layer 3/5 prerequisites are implemented and verified.

### During parallel coding
- Each owner supplies a small mock or fixture for any owner-managed interface so the other can proceed.
- Complete Wave 2 immediately after parallel coding begins; do not make internal A/B schemas a prerequisite for the first PRs.
- A thin read-only end-to-end baseline is the first integration milestone; do not wait for all four scenarios or for Layer 4 enforcement to be complete (the runtime topology must already be agreed).
- Start six-layer implementation (five plus Layer 6, output redaction) immediately after that baseline; complete remaining scenarios/features in parallel where interfaces permit.
- Changes to shared contracts are discussed before implementation changes.
- Integrate small PRs frequently.
- Keep a known-good `main` branch.

### At integration
- Start from a clean checkout.
- Bring up dependencies in the documented order.
- Test one complete incident path.
- Test a restart request with approval denied and approval granted.
- Verify no direct Harness → MCP bypass exists; confirm the legitimate Policy Enforcement → MCP path works.
- Verify restart denial when Layer 5 is disabled, Layer 3 is enabled, and no durable Audit ACK is available.
- Separately verify Layer 5 detective independence with Layers 1–4 disabled and a safe, non-destructive probe; confirm durable event persistence.
- Verify audit queue vs durable-persistence semantics and failure behavior.
- Record exact commands, disabled-layer set, enforcement point, and outcomes in `TRACE.md`.

## 8. Definition of Done

A component is complete only when:
- Its agreed contract is implemented.
- Input validation and error behavior are tested.
- Unit tests pass.
- Relevant integration tests pass or a documented dependency remains.
- Logs/audit behavior is defined.
- Security boundaries are not bypassable through an alternate path.
- Documentation describes actual behavior, not intended behavior.
- The other contributor has reviewed the PR.

A security layer is complete only when its enforcement point is identified and its independent test evidence is recorded. A configuration file or a passing happy-path test alone is not sufficient.

## 9. Final setup decisions before implementation

The main ownership assignments are proposed in this document; the remaining kickoff decisions are operational:

1. Map Owner A and Owner B to the two actual contributors.
2. Confirm the implementation language/framework and repository conventions.
3. Confirm the shared Compose service names, internal ports, environment-variable names, and local run/test commands during Phase 1.
4. Agree the PR review rule and merge authority.
5. Assign one release owner for the final manual publication and demo checklist.
6. Recheck the current official challenge guide and submission instructions before release; optional coordination steps (such as a `hackathon-hub` issue) must not be mistaken for required acceptance criteria.

## 10. Initial meeting agenda

1. Read `WATCHTOWER_DESIGN.md` and mark disagreements.
2. Review `IMPLEMENTATION_PLAN.md` for scope, feasibility, and missing dependencies.
3. Confirm the proposed A/B split or swap responsibilities.
4. Confirm the proposed ownership: Layer 1 to B; Layer 4, Layer 5, shared Compose topology, and Red-Team coordination to A; Backend development override to B.
5. Approve Wave 1 contracts only: Alert, Tool, basic read-only Policy, and Toggle & Red-Team (`DISABLE_LAYERS`).
6. Assign editors/reviewers and a near-term freeze point for Wave 2: Identity, Approval, Audit event/ACK, and restart-specific Policy extension.
7. Agree the thin read-only baseline milestone and the security work that starts immediately afterward.
8. Confirm the submission checklist: `SCENARIO.md`, `TRACE.md` (or `REDTEAM.md`), `SUBMIT.md`, `README.md`, Apache-2.0 `LICENSE`, public repository name/visibility, `submission-v1` tag, team roster, and demo artifact/link.
9. Assign one release owner and agree the manual publication and demo verification steps.
10. Agree the first two pull requests and their acceptance criteria.

## 11. Official submission and release requirements

The final release must satisfy the current Challenge #5 submission instructions:

- Publish the repository under the `agentic-ai-security-biu-2026` organization as `ch5-<team-slug>`. It may remain private during development but must be **made public manually by the release owner by 22 December 2026, 23:59**. Do not rely on scheduled automation to change repository visibility.
- Create the `submission-v1` tag on the default branch.
- Complete `SUBMIT.md` and include an Apache-2.0 `LICENSE`.
- Complete `SCENARIO.md` and `TRACE.md` (or `REDTEAM.md`), with evidence for at least five independent layers (six counted, including Layer 6) and the required independence demonstration.
- Update `README.md` with the team name, member names and GitHub usernames, Challenge #5 identification, run instructions / pointer to the guide, and a demo link accessible without requesting permission.
- Provide slides or a recording of **no more than 5–7 minutes**; link it from `README.md`.
- Check the repository for secrets, credentials, and real sensitive data before making it public.

These are submission requirements, not optional stretch goals. The release owner should verify each item against the official `SUBMIT.md` immediately before publication. An optional `hackathon-hub` issue titled `Submission: ch5-<team-slug>` with the repository link may be opened if the organizers use that workflow; it is not mandatory unless the official instructions say so.

## 12. Status

This is the working ownership baseline for implementation. Owner A/B must be mapped to the actual contributors at kickoff. Wave 1 contracts are the immediate coding gate; Wave 2 contracts must be approved before the dependent security integrations and restart path. Reassignments require mutual agreement and an update to this document.
