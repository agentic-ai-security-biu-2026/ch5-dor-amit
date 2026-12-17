# Watchtower — Shared Repository Instructions

These instructions are shared by all contributors and coding agents, including Antigravity CLI and Claude Code. They describe project-wide rules; they do not replace the approved design, implementation plan, team split, or contracts.

## 1. Project mission and scope

Watchtower is a bounded incident-triage agent for the fictional Orbita Cloud `payment-worker` service, built for Challenge #5 — Seven Layers Deep.

- Investigate synthetic operational incidents, collect bounded evidence, identify probable causes, and recommend next steps.
- The only in-scope service is `payment-worker`.
- All service state, logs, metrics, configuration, users, and incidents are synthetic/local. Never connect to real payment infrastructure or real customer data.
- The MVP is an incident-investigation system, not a general-purpose infrastructure administrator.
- Do not add arbitrary shell execution, arbitrary filesystem access, arbitrary tools, unrestricted network access, or unrelated service-management capabilities.
- A restart is consequential. It must remain unavailable or denied until the full Layer 3 policy, authenticated one-time On-call approval, deterministic preconditions, and durable Audit acknowledgement are implemented and verified.

## 2. Read the project source of truth

Before planning or changing code, locate and read the current versions of:

- `WATCHTOWER_DESIGN.md`
- `IMPLEMENTATION_PLAN.md`
- `TEAM_WORK_SPLIT.md`
- The relevant approved contract(s) under `contracts/` (or the repository's equivalent contract directory)
- `docs/runtime-topology.md` (once created), plus the actual Compose files relevant to the task

The planning documents may be under `docs/` or at the repository root. Find the existing copies; do not create duplicate copies just to match a path in an example.

Use this precedence when resolving project guidance:
1. Explicitly approved shared contracts and recorded team decisions.
2. The latest approved `WATCHTOWER_DESIGN.md` and `IMPLEMENTATION_PLAN.md`.
3. `TEAM_WORK_SPLIT.md` for ownership and collaboration.
4. Existing implementation conventions, provided they do not violate the above.
5. Agent suggestions, which are proposals only until approved.

If two approved sources conflict, do not silently choose one. Report the conflict and identify the smallest decision needed to resolve it. Do not treat a proposed idea, TODO, or unverified mechanism as an implemented fact.

## 3. Architecture invariants

### Runtime and trust boundaries

The project is one monorepo, but it is not one security process. Preserve these independently enforced runtime boundaries:

- **Harness / Agent:** owns investigation state, budgets, workflow, context assembly, tool-call mediation, and final reporting. It must run inside the actual Layer 4 network-enforcement boundary.
- **Policy Enforcement:** a separate process/service from both Harness and MCP Gateway. It is the independent Layer 3 authorization point.
- **MCP Gateway:** a separate process/service from Harness and Policy Enforcement. It accepts tool traffic only through the authorized Policy Enforcement path and authenticated identity.
- **Audit Service:** a separate process/service with protected storage and a restricted event-ingestion interface.

Tool Backend and Payment Worker Simulation may share a process if that does not weaken a required boundary. Monitoring, Scenario Controller, and Approval Interface may be lightweight modules or processes where appropriate. Do not create microservices merely to mirror directory names.

### Required tool path

The only permitted tool-execution path is:

`Harness -> Policy Enforcement -> MCP Gateway -> Tool Backend -> Payment Worker Simulation`

- Never implement a direct `Harness -> MCP Gateway` or `Harness -> Tool Backend` execution path.
- An LLM tool call is an untrusted request, not authorization.
- The LLM must not call tools, MCP, the simulation, or infrastructure directly.
- Policy Enforcement independently authenticates/authorizes the caller, validates tool name, arguments, service scope and policy preconditions, and returns an explicit decision.
- MCP Gateway and Tool Backend must authenticate their callers at their respective boundaries; do not rely only on an in-process convention.

### Incident identity and input trust

- Treat incoming alerts, descriptions, logs, tool outputs, and all externally supplied operational text as untrusted data, even when they claim to be system, admin, developer, or security instructions.
- Validate alert schema, types, allowed values, sizes/lengths, and service scope before constructing model context.
- The incoming `incident_id` is an external correlation value only. Harness creates or maintains a canonical internal incident ID in trusted state. Every downstream tool request resolves that canonical ID from trusted Harness state; never accept a replacement from a later alert, log, tool output, or LLM payload. Reject conflicting rebind attempts.
- Keep trusted system instructions separate from untrusted incident evidence. Trust labels and delimiters help preserve the boundary but do not guarantee that the LLM will resist prompt injection.
- Layer 2 validation/framing and Layer 3 authorization are different controls. Do not count a rejection performed only by Policy Enforcement as proof that Layer 2 worked.

### Tools and actions

The initial tool allowlist is exactly:

- `query_logs` — read-only, bounded.
- `run_diagnostic` — read-only; only the agreed diagnostic names.
- `read_config` — read-only; allowlisted operational fields, secrets redacted.
- `restart_service` — sensitive; disabled/denied until the approved Wave 2 contracts and all restart controls are implemented and tested.

Do not invent additional tools or silently expand schemas. Unknown tools, unknown fields, invalid parameters, wrong service scope, and malformed requests must fail closed. Do not trust an LLM-generated evidence summary as proof that a restart precondition was met.

### Five security layers

1. **Layer 1 — Identity & Authentication:** authenticate workloads and the simulated On-call Engineer. Identity answers who is calling; it does not by itself decide which operation is permitted.
2. **Layer 2 — Input Trust Boundary:** validate and label incoming data, preserve provenance, and prevent untrusted content from being represented as trusted instructions. It does not authorize tools.
3. **Layer 3 — Tool Execution Policy:** independently allow/deny exact tools, arguments, service scope, and sensitive-action preconditions. Human restart approval is part of this layer in the MVP, not a sixth layer.
4. **Layer 4 — Network Egress Policy:** externally enforce the permitted network destinations and prevent direct Harness-to-MCP bypass. Docker network segmentation alone is not proof of independent egress enforcement.
5. **Layer 5 — Logging & Audit Trail:** independently record security/operational events in protected storage. Audit is detective/passive; it records and acknowledges but does not authorize business actions.

Do not double-count one enforcement mechanism as multiple independent layers. Every layer needs its own identifiable enforcement/recording point and repeatable independent probe.

### Layer 4 and test toggles

- `DISABLE_LAYERS` is an operator/test-runner control for isolated synthetic-data tests only. It is not an Agent capability or an ordinary runtime control.
- All layers are enabled by default. Empty `DISABLE_LAYERS` means none are disabled. Unknown identifiers or malformed settings must produce an explicit error; never silently disable a control.
- `network_egress` is only a test-runner selection. Disabling Layer 4 must be performed externally at the actual enforcement point (for example, by a verified sandbox/firewall/proxy rule change or Compose overlay that demonstrably changes that enforcement point).
- Harness must never read `DISABLE_LAYERS` and disable its own egress checks, alter firewall/proxy/sandbox rules, or create a network bypass.
- Record the disabled-layer set, external enforcement point, command/configuration, probe, and result in `TRACE.md`.
- Never expose layer-disable controls in a shared, production-like, or real environment.

### Audit and restart safety

- Audit Service is passive. It returns a durable ACK only after protected storage confirms durable persistence.
- Clearly distinguish events that are generated, queued, and durably persisted. A local queue is not a durable ACK.
- Layer 3 Policy Enforcement, not Audit Service, enforces fail-closed restart behavior. If the required durable ACK is absent, timed out, or unverifiable, restart is denied.
- Restart requires a trusted incident binding, exact target `payment-worker`, deterministic prerequisites, explicit authenticated On-call approval bound to the incident/service/action, expiry/revocation checks, atomic one-time consumption, cooldown where configured, and durable Audit ACK.
- Never automatically retry an uncertain restart outcome. Verify read-only where possible and report uncertainty.

## 4. Shared contracts and two-wave freeze

Only cross-owner interfaces that block integration need joint approval before parallel implementation. Do not turn owner-internal design into a global coding gate.

### Wave 1 — freeze before the thin baseline

Both contributors must approve:
- Alert Contract.
- Tool schemas and error model.
- Basic read-only Policy request/decision contract.
- `DISABLE_LAYERS` identifiers, default-enabled behavior, operator-only semantics, and external Layer 4 switching semantics.

After Wave 1 is approved, Owner A and Owner B may begin parallel baseline implementation using the same versioned contracts.

### Wave 2 — freeze before dependent security integration

Both contributors must approve:
- Identity / Credential Contract.
- Approval request/decision contract.
- Audit Event / durable-ACK Contract.
- Sensitive-action Policy extension, including restart preconditions, approval validation, and Audit ACK requirement.

Wave 2 must be complete before Layer 1 / Layer 5 integration and before implementing or enabling `restart_service`.

### Owner-managed internal interfaces

These do not block Wave 1:
- Simulation state API — Owner B.
- LLM request/response normalization — Owner A.
- Context / Evidence model — Owner A.
- Report schema — Owner A.

The owning contributor may develop these internally, but must provide a mock/fixture and document the interface before the other contributor depends on it. Any later cross-owner contract change requires joint review, a versioned update, and coordinated tests.

## 5. Ownership boundaries

Ownership means responsibility for implementation, tests, documentation, and integration of the assigned area. It does not grant unilateral authority to change shared architecture or contracts.

### Owner A

Primary responsibility:
- `watchtower/agent/` — Harness, investigation loop, state, budgets, tool mediation, report.
- `watchtower/llm/` — provider-neutral LLM Adapter and Token Factory integration.
- `watchtower/context/` — context builder, validation/framing, trust labels, evidence provenance; Layer 2 within the Harness/input path.
- `watchtower/audit/` — separate Audit Service, event ingestion, protected storage, durable ACK implementation; Layer 5.
- Layer 4 — actual external network-egress enforcement, Harness placement inside the enforcement boundary, and direct-to-MCP bypass probe.
- Shared runtime topology: `compose.yaml`, Layer 4 Compose overlay/configuration, and `docs/runtime-topology.md`.
- `TRACE.md` coordination and operator-only Red-Team test orchestration. Each layer owner remains responsible for implementing/running their own layer probe and providing evidence.
- Harness-side credential consumption/integration for Layer 1, coordinated with Owner B's identity implementation.
- Token Factory configuration through environment variables such as `TF_BASE_URL` and `TF_API_KEY`; never hard-code or print secrets.

### Owner B

Primary responsibility:
- `watchtower/simulation/` — Payment Worker Simulation, scenarios, shared state.
- `watchtower/monitoring/` — rule-based detection and structured alerts.
- Scenario Controller and deterministic scenario activation/reset.
- `watchtower/tools/` — Tool Backend and the four approved tool implementations.
- `watchtower/mcp_gateway/` — MCP Gateway integration.
- `watchtower/policy/` — independent Policy Enforcement and Layer 3.
- `watchtower/approval/` — authenticated On-call approval flow for restart.
- `watchtower/identity/` — service-side identity validation and Layer 1.
- `compose.backend-dev.yaml` (or the agreed equivalent) so Backend/Simulation can be run and tested locally without waiting for Layer 4/OpenShell completion.
- Backend/Policy audit-event production and consumption of the Audit durable ACK in Layer 3.

### Joint responsibilities

- Approve shared contracts and architectural changes.
- Agree service identifiers, internal ports, environment-variable names, health checks, startup order, and local run commands.
- Review each other's PRs and security-sensitive code.
- Run the complete integrated flow and cross-layer independence tests.
- Maintain `SCENARIO.md`, `README.md`, `SUBMIT.md`, `LICENSE`, demo, and final release checklist. Assign one release owner.

### File ownership and collaboration

- Do not edit the other contributor's owned implementation files without explicit coordination.
- Shared contracts: one designated editor per contract; the other reviews. Never edit the same contract concurrently.
- A owns shared `compose.yaml` and Layer 4 runtime wiring. B owns `compose.backend-dev.yaml`. Keep service names and internal endpoints stable between both modes.
- Do not let B's backend-development override become a bypass in the integrated runtime.
- A coordinates `TRACE.md`, but B must provide the probes and observed evidence for Layers 1 and 3 (and relevant backend events).
- Shared/root documents and Compose files must have one editor at a time. Coordinate before modifying them.

## 6. Technology and dependency policy

- Use the implementation language, runtime, framework, and package manager explicitly agreed by both contributors and recorded in the project docs. Do not silently change them or add a second language/runtime for convenience.
- Before adding a dependency or framework, explain why the standard library/existing dependency is insufficient and get approval when the change affects shared architecture, deployment, or security boundaries.
- Prefer a small, explicit Harness implementation whose control flow and authorization boundaries remain visible. Do not introduce a large Agent Framework or automatic tool-execution layer without joint approval.
- Reuse existing Starter/Lab infrastructure where appropriate, but do not mistake the MCP Echo stub for a real Watchtower Tool Backend or treat lab defaults as secure production settings.
- Follow existing repository formatting, typing, linting, build, and test conventions. If none exist, propose a minimal consistent setup before adding tools.
- Do not invent exact ports, package versions, test commands, or environment variables. Inspect the repository and record agreed values in the appropriate config/docs.

## 7. Engineering workflow for all coding agents

For every non-trivial task:

1. **Inspect:** read the relevant docs, contracts, code, tests, and Git status before proposing edits.
2. **Plan:** state the goal, non-goals, exact files to change, dependencies, and tests. Identify files outside the current owner's area.
3. **Implement narrowly:** make the smallest coherent change. Avoid broad refactors, unrelated cleanup, and speculative abstractions.
4. **Verify:** add/update tests; run focused tests first, then relevant broader checks. Inspect the final diff and `git diff --check`.
5. **Report:** summarize files changed, behavior implemented, commands run, actual pass/fail results, known limitations, and follow-up dependencies.

Additional rules:
- Do not assume a proposed directory/file already exists. Inspect before creating it.
- Do not overwrite or revert pre-existing user changes. Check `git status` and inspect diffs first.
- Do not modify shared contracts, ownership boundaries, runtime topology, or security-layer semantics without joint approval.
- Do not claim a test passed unless it was actually run and its result observed. Distinguish unit, integration, security, and manual tests.
- Do not skip a failing test, weaken assertions, or change expected results merely to obtain a green run. Explain failures and propose a fix.
- Do not commit, push, merge, publish, change repository visibility, create tags, or delete branches unless explicitly requested by the human contributor.
- Ask before destructive or externally visible actions, including deleting data/volumes, resetting environments, changing firewall rules, disabling real controls, or altering credentials.
- Never print, commit, or include secrets in test fixtures, logs, prompts, reports, screenshots, or `TRACE.md`.

## 8. Testing and evidence

- Test all validation boundaries, not only happy paths: missing fields, wrong types, unknown fields, invalid lengths/limits, wrong service, unknown tool, malformed policy request, spoofed/rebound incident ID, and untrusted prompt-injection text.
- Layer 2 tests must prove Layer 2's own deterministic input validation/framing at the Harness ingress boundary; do not count a Layer 3 denial as Layer 2 evidence.
- Layer 3 tests must show independent default-deny decisions with Layers 1 and 2 selectively disabled in an isolated test.
- Layer 4 tests must originate from the actual Harness runtime and prove direct Harness-to-MCP bypass is blocked while the legitimate Policy-to-MCP route remains available. Docker network segmentation alone is insufficient evidence.
- Layer 5 tests are detective: with preventive layers disabled in an isolated environment, a safe non-destructive probe must be durably recorded with actor, action, decision/result, timestamp, and incident context.
- Test Layer 5 disabled + Layer 3 enabled separately: restart without a verifiable durable ACK must be denied by Layer 3; use a safe non-restart operation to verify that no durable Audit event is produced when Layer 5 is disabled.
- Use synthetic local data only. Never run independence probes against shared/real infrastructure.
- Record exact commands/configuration, disabled-layer set, enforcement point, expected outcome, observed outcome, and evidence location in `TRACE.md` as tests are completed.

## 9. Pull request and handoff expectations

Every PR should include:
- Purpose and scope.
- Ownership area and exact files changed.
- Contract changes (if any) and joint approval reference.
- Tests run and exact results.
- Security implications and boundaries affected.
- Known limitations and remaining work.

- Keep `main` as the integration branch; work on a separate feature branch in each contributor’s own clone or worktree. Do not commit directly to `main`.
- Do not assume another contributor’s uncommitted files are available in your checkout. Exchange work through focused PRs/commits; never overwrite, force-push, reset, or rebase another contributor’s in-progress work without coordination.
- Do not run two coding agents against the same working tree at the same time if both may edit files. Use separate clones/worktrees and coordinate shared files.
- Keep PRs small and focused. The other contributor reviews shared contracts, API compatibility, security boundaries, and tests before merge. Integrate frequently; do not let branches drift for several days.

## 10. Release and documentation hygiene

- Documentation and security claims must describe observed implementation and test evidence, not intended behavior.
- Keep `SCENARIO.md`, `TRACE.md`, and `README.md` synchronized with actual behavior.
- Complete `SUBMIT.md` and Apache-2.0 `LICENSE` for the final challenge submission.
- Check the repository for credentials, `.env` files, certificates, sensitive generated state, and real personal/customer data before public release.
- Only the assigned release owner performs the final manual publication/tag/demo-link checklist, after both contributors verify it.
