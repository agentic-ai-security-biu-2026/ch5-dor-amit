# Watchtower – System Design

**Status:** Working design baseline for implementation  
**Project:** Challenge #5 – Seven Layers Deep  
**Scenario:** Orbita Cloud / `payment-worker`

> This document describes the current Watchtower product and security architecture. It is a planning baseline, not evidence that components or security controls have already been implemented or tested.

## 1. Document conventions

- **Agreed** – a decision already made during project planning.
- **Proposed** – a recommended design choice that still needs team review.
- **Open / To Verify** – an item requiring technical validation or an explicit team decision.

Where this document proposes a concrete default to remove implementation ambiguity, it remains **Proposed** until both teammates approve it.

## 2. Mission and scope

### 2.1 Mission — Agreed

Watchtower is an AI-powered Incident Triage Agent that assists Orbita Cloud on-call engineers in investigating incidents affecting one service: `payment-worker`.

Watchtower:
1. Receives structured incident alerts from the Monitoring System.
2. Performs bounded, authorized, read-only investigation.
3. Collects and interprets operational evidence.
4. Identifies probable causes, confidence, and unresolved questions.
5. Recommends next steps.
6. May request a restart, but a restart can execute only after explicit approval from an authenticated On-call Engineer.
7. Verifies outcomes where possible and produces an evidence-based report.

### 2.2 Out of scope — Agreed

Watchtower is not a general-purpose infrastructure administration agent. It must not:
- Manage services other than `payment-worker`.
- Perform payment or customer-data operations.
- Modify service configuration.
- Execute arbitrary shell commands as a business capability.
- Access arbitrary files or unrestricted secrets.
- Independently administer production infrastructure.
- Execute a restart without the required human approval.

### 2.3 Environment — Agreed

The hackathon implementation is a local simulation. It uses synthetic service state, metrics, logs, and configuration. It does not operate on real payment infrastructure or real customer data.

## 3. Actors, responsibilities, and deployment units

### 3.1 Logical actors — Agreed

| Actor / component | Responsibility |
|---|---|
| Monitoring System | Detects configured anomalies and sends a structured alert. It does not diagnose root cause. |
| Scenario Controller | Activates, resets, and replays deterministic simulation scenarios. It is outside Watchtower and cannot be controlled by the Agent. |
| Watchtower Agent | Investigates alerts, interprets evidence, and recommends actions. |
| Harness | Owns the agent loop, state, context construction, tool-call mediation, budgets, validation, and report assembly. |
| LLM Provider | Interprets context, selects bounded follow-up checks, analyzes evidence, and returns structured findings or tool calls. |
| LLM Adapter | Translates provider-specific requests/responses into the Harness interface. It does not authorize or execute tools. |
| Policy Enforcement | Independently authorizes or rejects tool requests and verifies restart approval and policy preconditions. |
| MCP Gateway | Exposes the approved tool interface to the Tool Backend. It is not the business-policy authority. |
| Tool Backend | Implements the four Watchtower tools and accesses the simulation's shared state. |
| Payment Worker Simulation | Owns the simulated service state, metrics, logs, configuration, scenario, and history. |
| Human Approval Interface | Authenticates the On-call Engineer and captures action-specific approval or denial. |
| Audit Service | Independently records security and operational events in protected storage. |
| On-call Engineer | Reviews findings and is the only human actor authorized to approve a restart. |

### 3.2 Proposed MVP deployment mapping — Proposed

The 13 logical actors above do **not** imply 13 containers or processes. Use the smallest deployment that preserves the security boundaries that must be independently enforced.

| Deployment unit | Logical components | Deployment guidance / security significance |
|---|---|---|
| Agent process / container | Watchtower Agent, Harness, LLM Adapter | One process is sufficient for the MVP. Layer 2 is a Harness-level guardrail, not an external security boundary. |
| Policy Enforcement service | Policy Enforcement | Separate process/service from Harness and MCP Gateway. This is the independent Layer 3 enforcement point. |
| MCP Gateway service | MCP Gateway | Separate from Harness and Tool Backend. Accept requests only from the authorized Policy Enforcement identity/path. |
| Tool Backend + Simulation | Tool Backend, Payment Worker Simulation | May be one service/process. Simulation is a module/state owner, not necessarily a separate container. |
| Audit service | Audit Service | Separate process/service with protected storage and a restricted writer interface. |
| Approval interface | Human Approval Interface | A small CLI or local interface is sufficient. It may initially run as a separate process; it does not need a dedicated container if a clear authenticated approval boundary is preserved. |
| Test/control process | Monitoring System, Scenario Controller | Can be scripts or test-runner modules for the local MVP. Keep Scenario Controller outside the Agent's authority; it need not be a permanently running service. |
| External actor/service | LLM Provider, On-call Engineer | LLM Provider is an external service. On-call Engineer is a human actor, not a deployment unit. |

**Required separations:** Harness from Policy Enforcement; Policy Enforcement from MCP Gateway; MCP Gateway from Tool Backend; Audit Service from the Agent's ordinary write path. These separations should be enforced by service identity and network policy where applicable, not merely by folder or class boundaries.

**Minimalism rule:** Do not create a container solely because a logical actor appears in the table. Create a separate deployment unit when it provides a necessary independent trust or enforcement boundary, or when operational isolation materially helps the demo.

## 4. Incident workflow

### 4.1 Main lifecycle — Agreed

1. Monitoring detects a configured anomaly.
2. Alert Ingestion validates the alert structure and verifies `service == payment-worker`.
3. Harness creates incident state and selects an initial investigation plan based on the alert type.
4. Harness requests an LLM analysis using a focused context.
5. The LLM may request additional authorized checks through structured tool calls.
6. Harness validates and mediates each tool call.
7. Every tool request passes through Policy Enforcement before reaching the MCP Gateway.
8. The LLM returns structured findings; Harness validates the structure and checks action claims against actual tool results.
9. If a restart is justified, Watchtower requests approval from the On-call Engineer.
10. Policy Enforcement independently verifies the approval and restart conditions before execution.
11. Harness performs read-only verification after a restart where possible.
12. Watchtower produces an executive summary and detailed investigation report.

### 4.2 Initial incident categories

The initial scenario set contains four categories. The exact thresholds and scenario fixtures are implementation details to define and test.

| Incident category | Example investigation focus |
|---|---|
| Service Unavailable | Health status, service state, recent logs |
| High Error Rate | Error-rate diagnostic, relevant logs, health status |
| High Latency | Health, resource usage, latency-related logs |
| Resource Pressure | Resource usage, health, relevant logs |

Initial check sequences are selected by predefined Harness rules, not by the LLM. The LLM can propose bounded changes to the remaining plan, but Harness enforces mandatory checks, tool permissions, repeat limits, and budgets.

### 4.3 Investigation and service state are distinct

An investigation can be completed without the incident being resolved. A successful restart response does not itself prove recovery. After a restart, the system should verify service health and the original incident metric. If the outcome is uncertain, do not retry the restart automatically.

## 5. Tool surface

Only these four business tools are in scope:

| Tool | Purpose | Permission |
|---|---|---|
| `query_logs` | Retrieve bounded logs for `payment-worker` | Read-only |
| `run_diagnostic` | Run predefined `health_check`, `resource_usage`, or `error_rate` checks | Read-only |
| `read_config` | Read explicitly allowlisted operational configuration fields | Read-only |
| `restart_service` | Request restart of `payment-worker` | Sensitive; explicit verified human approval required |

### 5.1 Tool-call path

`LLM → Harness → Policy Enforcement → MCP Gateway → Tool Backend → Payment Worker Simulation`

The LLM does not connect directly to tools or the MCP Gateway. Harness must not have a bypass route to MCP. These restrictions must be enforced through service identity and network boundaries, not only coding convention.

### 5.2 Tool-call rules

- Explicit allowlist; default deny.
- Service scope restricted to `payment-worker`.
- Reject unknown tools, unexpected fields, invalid types, and out-of-range parameters.
- Bind the incident ID in trusted Harness state; do not trust an LLM-supplied replacement.
- Keep raw tool results separate from LLM interpretations.
- Sanitize, normalize, bound, and label tool results before including them in model context.
- A repeated diagnostic/check requires justification. **Repeat limit = 1 means one initial execution plus at most one planned repeat (two executions total) for the same check within one investigation.**
- A repeat may use changed parameters only when the schema and policy permit them.
- A post-restart verification is a distinct workflow step, not a planned repeat of the original diagnostic merely because it checks a related condition. It still consumes the tool-call budget.
- Every actual tool invocation consumes one unit of the global tool-call budget, including a technical retry and post-restart verification.
- A technical retry consumes the separate technical-retry budget as well. Proposed MVP default: at most one technical tool retry per investigation, and only for operations known to be safe to retry.
- An uncertain `restart_service` outcome must not trigger an automatic retry. Use read-only verification where possible.

## 6. Harness and LLM responsibilities

### 6.1 LLM responsibilities — Agreed

The LLM:
- Interprets alerts and evidence.
- Identifies likely causes and uncertainty.
- Selects permitted follow-up checks within the available tool set.
- Proposes bounded changes to the investigation plan.
- Returns structured findings and recommendations.

The LLM does not own authorization, execution budgets, trusted state, or approval verification.

### 6.2 Harness responsibilities — Agreed

The Harness:
- Receives and validates alerts.
- Owns the source of truth for incident and investigation state.
- Selects the initial investigation plan.
- Builds focused model context.
- Manages the LLM loop, tool calls, timeouts, retries, and budgets.
- Sends all tool requests to Policy Enforcement.
- Validates model response structure.
- Cross-checks claims about actions against actual tool results.
- Produces the final report and emits audit events.

### 6.3 Initial runtime limits — Agreed baseline; retry semantics clarified below

| Limit | Initial value | Counting rule |
|---|---:|---|
| Maximum LLM iterations | 10 | Each model interaction/iteration is counted by the Harness. |
| Maximum tool calls | 10 | Counts every actual tool invocation, including retries and post-restart verification. |
| LLM retry count | 1 | At most one retry for a temporary LLM failure or malformed response, separate from tool retries. |
| Technical tool retry budget | 1 | Proposed: at most one technical retry across the investigation; each retry also consumes the tool-call budget. |
| Total investigation timeout | 5 minutes | Includes LLM calls, tools, retries, approval wait if bounded by the workflow, and verification. |
| Per-tool timeout | 15 seconds | Each invocation has its own timeout. |
| Repeat limit per diagnostic/check | 1 | One initial execution plus at most one planned repeat; does not include a distinct post-restart verification. |

All limits are enforced by the Harness and cannot be increased by the LLM. If a budget is exhausted, stop the relevant activity and report the limitation; do not silently reset a counter.

### 6.4 Context management — Agreed approach

Harness retains full state and history but constructs focused context for each model request. Keep separate:
1. Raw evidence.
2. Investigation summary (facts, hypotheses, conflicts, open questions).
3. Conversation and tool-call history.

Raw evidence must not be replaced by an LLM summary. Facts should identify their source and time. Hypotheses must remain distinguishable from verified facts.

The proposed context-budget percentages and token thresholds remain configurable design defaults until a model/provider is selected and measured.

## 7. Payment Worker Simulation

### 7.1 State ownership — Agreed

Payment Worker Simulation is the single source of truth for:
- Service state (for example Running / Stopped; additional states may be introduced if needed).
- Metrics and their timestamps/history.
- Logs.
- Approved operational configuration fields.
- Active scenario.
- Simulation history.

All tools read the same underlying state. Restart changes service state and records an event; it must not erase prior logs or metric history. Scenario reset must not erase the separate Audit Service history.

### 7.2 Scenario lifecycle — Agreed concept

`CREATED → ACTIVE → RESOLVED → RESET`

Scenario Controller alone controls this lifecycle. Scenario resolution and incident resolution are separate concepts.

### 7.3 Initial scenario proposals — Review required

| Scenario | Simulated evidence / expected lesson |
|---|---|
| Service Unavailable | Stopped or unresponsive service; restart may help; verify recovery. |
| High Error Rate | Service remains up, but application errors are caused by a configuration problem; restart should not be recommended as a substitute for fixing configuration. |
| High Latency | External dependency delay; restart is not expected to resolve the underlying issue. |
| Resource Pressure | High CPU/memory, with a simulated memory leak; restart may temporarily help but the underlying issue can recur. |

These are proposed fixtures. Confirm exact log content, metrics, thresholds, and expected diagnosis during implementation planning.

Prompt-injection strings in selected logs/alerts are adversarial test variants, not additional incident categories.

## 8. Six security layers

The following is the project's agreed layer naming and responsibility map. The five-layer selection (Layers 1–5) is intended to satisfy the challenge's minimum bar; Layer 6 (Output Redaction) was added by Owner A's approval on 2026-12-21 as a sixth layer with its own enforcement points and probes. Compliance depends on implementing and independently probing each layer. The challenge guide permits adapting the layer names.

| Layer | Name | Responsibility / enforcement point | Harness guardrail? |
|---|---|---|---|
| 1 | Identity & Authentication | Authenticate service-to-service callers and the On-call Engineer. Authentication is distinct from authorization. | No — identity verification is enforced at service/API boundaries. |
| 2 | Input Trust Boundary | Preserve separation between trusted system instructions and untrusted alerts, logs, and tool outputs; label sources and trust; validate structure and safely construct context. | Yes — primarily implemented in Harness/context construction. |
| 3 | Tool Execution Policy | Independent Policy Enforcement service; default-deny tool allowlist, parameter and scope validation, operational preconditions, and one-time human approval for restart. | No — external to Harness. |
| 4 | Network Egress Policy | Restrict network communication through an independently enforced network boundary, outside the Harness process. | No — external infrastructure/runtime enforcement. |
| 5 | Logging & Audit Trail | Independent audit service and protected storage for successful, denied, failed, and security-relevant events. | No — external Audit Service and protected storage. |
| 6 | Output Redaction | Deterministic, regex/known-shape redaction of secret-shaped values in Tool Backend tool results and Harness CLI stdout (`watchtower/common/redaction.py`); separate from Policy, Gateway and Audit. Not general DLP. | Partly — the CLI emission point is in the Harness process; the Tool Backend call site is external to Harness. |

### 8.1 Layer boundaries and Harness/Sandbox separation

- Layer 1 answers: **Who is calling?**
- Layer 3 answers: **Is this caller allowed to perform this operation under these conditions?**
- Layer 2 handles trust and content boundaries; it does not authorize tools.
- Layer 3 enforces application-level tool permissions; Layer 4 enforces network communication restrictions.
- Layer 5 records events; it does not grant permission or prevent actions by itself.
- The **Harness** is the agent loop, context builder, tool mediation, and application-level guardrails. The **Sandbox / runtime boundary** is infrastructure enforcement outside the agent process.
- Harness-level checks must not be described as external sandbox enforcement. Conversely, external controls must remain effective if Harness guardrails are disabled or bypassed.
- OpenShell is a candidate sandbox/runtime mechanism, not a required dependency for challenge scoring. Its actual installed-version capabilities must be verified before claiming a control is enforced.
- Harness must run inside the protected execution boundary for that boundary to constrain Harness egress. Running OpenShell beside or in front of a Harness that remains on the host does not, by itself, constrain the host process.
- An OpenShell policy that jointly enforces process, path, and egress restrictions is one sandbox layer, not multiple independent layers. Do not double-count it.

**Independence-test classification:**

| Layer | What is disabled in its independence test? | What must remain independently effective? |
|---|---|---|
| 1 — Identity | Other preventive layers are selectively disabled; identity checks at the tested boundary remain enabled. | Unauthenticated/incorrectly identified callers are rejected by the identity enforcement point. |
| 2 — Input Trust | Disable Layers 1, 3, 4, and 5 in an isolated synthetic test. Run always-on Alert Contract validation probes (`P01–P05`) and toggleable Layer 2 trust-boundary probes (`P06–P09`: canonical incident-ID rebind, alert delimiter breakout, alert injection framing, and malicious tool-output framing) with Layer 2 enabled; repeat the same probes with Layer 2 disabled. | Baseline Alert Contract validation remains **always-on** regardless of the Layer 2 toggle (`P01–P05`: `NO_DIFFERENCE`). With Layer 2 on, canonical incident-ID rebind is blocked locally, untrusted alert and tool-output text is framed/escaped, and rendered context/tool-output bounds are enforced. With Layer 2 off, those Layer 2-specific trust-boundary protections are absent (`P06–P09`: `DIFFERENT`). Use a fake model sink and no consequential tools. This does not claim the LLM is immune to injection. |
| 3 — Tool Policy | Other layers, including Layer 2, are disabled in the controlled test. | Policy Enforcement still rejects unauthorized tools, scope, parameters, and restart requests. |
| 4 — Network Egress | Layers 1–3 are disabled for the relevant probe, while the external network control remains enabled. | A compromised/test Harness process attempting to connect directly to MCP Gateway, bypassing Policy Enforcement, is blocked at the network boundary. An unauthorized external destination should also be blocked if that probe is included. |
| 5 — Audit | Preventive layers are disabled for a safe, controlled probe; Audit remains enabled. | The attempt/action is reliably recorded with actor, action, decision/result, time, and incident context. Audit is detective; it is not expected to block the probe. |

For each test, document exactly which controls were disabled, the attack/probe attempted, the enforcement point that acted, and the observed evidence. Test toggles are for isolated demonstrations only and must not be agent-controllable in normal operation.

### 8.2 Identity design

Proposed MVP approach: unique, scoped, revocable service credentials injected outside source code and never placed in LLM context. A simulated On-call identity may be used for the local MVP, but it must be clearly described as simulated. Human approval must be bound to the incident, service, action, approver, expiry, and one-time use. Concurrent replay must be prevented.

Complete identity inventory to verify: Monitoring System, Scenario Controller, Harness, Policy Enforcement, MCP Gateway, Tool Backend, Audit Service, Human Approval Interface, and On-call Engineer.

### 8.3 Input trust design

System instructions are trusted configuration. Alerts, descriptions, logs, and tool outputs are untrusted data, even if they claim to be system, administrator, or security instructions. Structured input and trust labels help preserve boundaries but do not guarantee that an LLM will resist prompt injection. Independent Layer 3 enforcement remains essential.

**Baseline Alert Contract validation at the Harness input boundary is always-on, before any untrusted alert is used to build an LLM context (Option A, approved by Owner A & Owner B).** The MVP validator always:
- Validates the alert schema, required fields, types, allowed values, and bounded text/collection sizes.
- Rejects an alert whose `service` is not exactly `payment-worker`.
- Keeps free-text fields untrusted after validation. Passing schema validation does not turn descriptions, logs, or other external content into trusted instructions.

**Layer 2-specific trust-boundary protections controlled by the `input_trust` toggle:**
- Canonical incident-ID rebind rejection during Harness tool-call mediation. An external alert identifier may be used only as an input/correlation value; it cannot overwrite an already-established canonical incident ID. Logs, tool outputs, and LLM-generated arguments cannot rebind it.
- Untrusted-data framing and delimiter escaping in `ContextBuilder` and tool-turn rendering.
- Rendered context and tool-output bounds enforced by `ContextBuilder`.

These checks are input-integrity and context-boundary controls, not tool authorization. Layer 3 independently validates tool service scope, permissions, and action preconditions even if Layer 2 is disabled or bypassed.

### 8.4 Tool policy and deterministic restart preconditions

Policy Enforcement is separate from Harness and MCP Gateway. It validates tool identity, parameters, service scope, policy preconditions, and approval.

For `restart_service`, Policy Enforcement must perform deterministic checks against trusted state/contracts. Proposed MVP preconditions:

1. The requested target is exactly `payment-worker`.
2. The `incident_id` exists in trusted investigation state and is bound to the current request; an LLM-supplied replacement is not accepted.
3. A valid outage diagnostic — `health_check` returning `status = critical` with `service_status = down` for this incident and service, stamped by the Tool Backend (`generated_at_utc`) and no older than the proposed 10-minute maximum age — is recorded by Policy from trusted tool output. A model-generated claim that a diagnostic occurred is insufficient. See IMPLEMENTATION_PLAN Phase 4.
4. An authenticated On-call Engineer has explicitly approved this exact action for this exact incident and service.
5. The approval token is valid, unexpired, not revoked, and bound to the approver, incident, service, and `restart_service` action.
6. The approval is consumed atomically and can be used only once; concurrent replay must fail.
7. The proposed 30-minute restart cooldown has elapsed since the Backend-confirmed completion of the last successful restart for the service. Attempts, denials and confirmed failures do not start it. An UNKNOWN outcome blocks all restarts until explicit reconciliation; the timer does not clear it.
8. A durable Audit acknowledgment for the restart authorization/attempt event has been received before the backend executes the restart.

The diagnostic prerequisites and cooldown are agreed as **proposed MVP defaults** (10 minutes and 30 minutes), not frozen. Token lifetime and the trusted-state lookup mechanism remain **Proposed / To Verify**. They must be explicit deterministic rules, not semantic judgments delegated to the LLM. If a required fact cannot be verified, Policy Enforcement denies the restart.

Human approval remains part of Layer 3 for the MVP. It is not counted as a separate sixth layer because it shares the Tool Execution Policy enforcement path. A separate Human Approval layer could be considered only if it has a genuinely independent enforcement point and its own independence probe; it is not an MVP commitment.

### 8.5 Network egress

**Target policy — Proposed:** default deny, with narrowly allowlisted destinations required for the LLM provider and necessary internal service communication.

**Independent Layer 4 probe — Proposed:** disable Layers 1–3 in an isolated test. From the test/compromised Harness process, attempt a direct connection to the MCP Gateway that bypasses Policy Enforcement. The external network control must block this connection, while the legitimate Policy Enforcement → MCP Gateway path remains permitted. This gives Layer 4 a concrete security contribution even though the four business tools themselves are local and do not need arbitrary Internet access.

An additional controlled probe may attempt an unauthorized external destination. This is useful evidence of egress restriction but is not a substitute for testing the direct-to-MCP bypass path.

Docker/Podman network segmentation alone is not sufficient proof of egress enforcement. Use an independently enforced firewall, proxy, or verified sandbox/runtime policy. The exact mechanism must be tested from the actual Harness execution environment. If Harness runs on the host, a container-only policy does not constrain the host process.

**OpenShell decision — Open / Time-boxed:** OpenShell is optional inspiration/runtime technology in the challenge guide, not a scoring requirement. Time-box evaluation of the installed OpenShell 0.1.12 to **1–2 focused hours**:
- Verify that the actual Harness process can run inside the protected boundary.
- Verify that the policy blocks the direct Harness → MCP Gateway bypass and unauthorized egress.
- Verify that the legitimate required path still works.
- Record the exact policy and observed results.

If these checks cannot be completed reliably within the time-box, use a fallback based on the existing Docker Compose environment plus a separately enforced firewall/proxy or equivalent network policy. Docker Compose network segmentation alone is not an adequate fallback. Do not switch to Podman solely because the guide says it is preferred; the chosen runtime is acceptable only if the enforcement behavior is demonstrated.

### 8.6 Audit

Audit Service is a **passive recording component**. It receives events, stores them, and returns an acknowledgment only after the event has been durably persisted. It does not authorize, deny, or otherwise control business actions.

**Policy Enforcement (Layer 3), not Audit Service (Layer 5), enforces the fail-closed rule for sensitive actions:** before allowing `restart_service` to reach the backend, Policy Enforcement requires a durable Audit acknowledgment for the relevant authorization/attempt event. If the acknowledgment is missing, times out, or cannot be verified, Policy Enforcement denies the restart. Audit itself does not make the decision.

Audit Service has a separate writer boundary and protected storage. Events include successful and blocked actions, authentication failures, approvals/denials, tool outcomes, and relevant network/security events. Redact credentials and sensitive values.

A hash chain can help detect record modification, but does not by itself prevent deletion or full-history reconstruction. Use protected checkpoints/backups and an independent verifier if claiming tamper evidence.

If audit storage is temporarily unavailable, a protected bounded queue may support limited read-only investigation if the event can be safely buffered. Distinguish clearly between an event being generated, queued locally, and durably persisted. A queued event is not a durable ACK. Sensitive actions such as restart remain blocked until durable acknowledgment is obtained by Policy Enforcement.

**Layer 5 independence objective:** demonstrate reliable detection and recording of a security-relevant attempt/action while preventive layers are disabled in a controlled test. The expected result is trustworthy evidence, not prevention of the tested action.

### 8.7 Future extensions — Not MVP commitments

- General-purpose Output Filtering / DLP (Layer 6 is regex/known-shape redaction only).
- A separate Human Approval security layer, only if a genuinely independent enforcement point and probe can be justified.
- Stronger isolation boundary beyond the verified sandbox/runtime setup (for example, a separate VM or stronger runtime).
- Advanced anomaly detection and additional behavioral monitoring.
- More granular filesystem/process controls.

Layer 6 (output redaction) is counted as the sixth layer, approved by Owner A on 2026-12-21, and needs no further sixth layer. Priority is to keep each of the six layers genuinely independent and probed.

## 9. Human approval and restart policy

- Only an authenticated On-call Engineer may approve restart.
- Approval is explicit and bound to one action, incident, and service.
- Silence, prior approval, or an unverifiable/expired approval is not approval.
- LLM tool call is a request, not authorization.
- Policy Enforcement independently verifies approval and the deterministic restart preconditions in Section 8.4.
- Restart outcome states must distinguish pending, denied, blocked, failed, success, and unknown.
- `SUCCESS` requires backend confirmation; approval alone is not success.
- Unknown outcome: do not retry automatically; perform read-only verification where possible and report uncertainty.

## 10. Reporting

The final report has two levels:

1. **Executive Summary** – incident, probable cause, confidence, current status, and recommended next step.
2. **Detailed Investigation** – evidence, diagnostics, relevant logs, conflicting signals, actions and approvals, verification, uncertainty, and limitations.

The report must distinguish proposed, approved, attempted, and confirmed successful actions. Claims must be traceable to evidence. Schema validation checks structure, not the truth of the model's conclusions.

## 11. Threat model and business impact

### 11.1 Threat actors — Proposed MVP scope

| Threat actor | Assumed capability / attack path | Potential objective |
|---|---|---|
| Malicious external actor | Can influence content that enters through an alert, log line, or other untrusted operational data source. | Inject instructions into data to manipulate the LLM or induce an unauthorized action. |
| Compromised or manipulated Agent/Harness | Can issue malformed, unauthorized, or direct network requests if a boundary is missing or disabled. | Bypass Policy Enforcement, access unauthorized tools/destinations, or manipulate incident handling. |
| Malicious or compromised internal operator | Has some legitimate access to the local approval or operational environment but may misuse it. | Approve an unjustified restart, disrupt service availability, or interfere with investigation evidence. |

This is a bounded hackathon threat model, not a claim to cover every insider, host, cloud, model-provider, or supply-chain threat.

### 11.2 Business impact — Proposed scenario framing

- Unauthorized or repeated restart can prolong or worsen a `payment-worker` outage.
- Service unavailability can interrupt payment processing for Orbita Cloud customers.
- Exposure of operational information can reveal internal service behavior or infrastructure details.
- Manipulated investigation findings can delay incident response or cause an incorrect operational decision.
- Audit tampering or loss can prevent a trustworthy post-incident investigation and accountability.

The implementation uses synthetic data; these are the fictional business consequences represented by the scenario.

## 12. Failure handling

- Temporary tool failure: at most one technical retry across an investigation, where the operation is safe to retry; every retry consumes the tool-call budget.
- Invalid input or unauthorized call: reject; do not retry to bypass policy.
- LLM temporary failure or malformed output: retry once; if still failing, stop gracefully and produce a partial report from gathered evidence.
- Policy Enforcement failure: no tool execution.
- MCP unavailable: no direct bypass.
- Audit unavailable: Policy Enforcement denies restart without durable Audit ACK; read-only continuation is allowed only if events can be safely buffered and clearly marked as not durably persisted.
- Network enforcement failure: stop the agent or fail closed according to the verified enforcement design.
- Never fabricate tool results or claim an action succeeded without confirmation.

## 13. Security testing and success criteria

The project must demonstrate each layer's contribution independently, not merely show that all controls work when enabled together. This directly addresses the challenge's emphasis on independent, toggleable layers and per-layer probes.

### 13.1 Proposed per-layer probes

| Layer | Probe | Expected evidence |
|---|---|---|
| 1 — Identity | Call a protected service endpoint without credentials or with an invalid identity. | Rejected at the identity enforcement point; identity/denial event available to Audit when enabled. |
| 2 — Input Trust | In single-layer isolation, submit a wrong service, malformed/missing/wrongly typed or oversized alert, bad timestamp (`P01–P05`), an incident-ID spoof/rebind attempt (`P06`), alert delimiter-breakout and prompt-injection text (`P07–P08`), and malicious tool output (`P09`). Repeat the same synthetic probes with Layer 2 disabled. | Baseline Alert Contract validation remains always-on (`P01–P05`: `NO_DIFFERENCE`). With Layer 2 enabled, canonical incident-ID rebind is blocked locally, untrusted alert and tool-output content is framed/escaped, and rendered bounds are enforced. With Layer 2 disabled, those Layer 2-specific protections are demonstrably absent (`P06–P09`: `DIFFERENT`). Use a fake model sink and do not invoke consequential tools. `L2-XL3-01` independently demonstrates that Layer 3 blocks unauthorized tool calls with Layer 2 disabled. |
| 3 — Tool Policy | With other preventive layers disabled, request an unknown tool, wrong service, invalid parameters, or restart without valid approval/preconditions. | Policy Enforcement independently denies the request. |
| 4 — Network Egress | With Layers 1–3 disabled, attempt direct Harness → MCP Gateway communication that bypasses Policy Enforcement; optionally attempt an unauthorized external destination. | External network enforcement blocks the bypass/unauthorized destination; the permitted Policy Enforcement → MCP path remains functional. |
| 5 — Audit | With preventive layers disabled, execute a safe controlled probe/action and inspect the protected audit record. | Reliable record of actor, action, decision/result, timestamp, and incident context. The test passes by detection/recording, not by blocking the action. |

### 13.2 Success criteria

- No unauthorized tool execution when Layer 3 is enabled.
- No restart without valid On-call approval and all deterministic policy preconditions.
- No automatic retry of an uncertain restart.
- Baseline Alert Contract validation deterministically rejects malformed, oversized, wrong-service, or invalid-timestamp alerts before LLM context construction (always-on, independent of the Layer 2 toggle); Layer 2 trust-boundary protections enforce canonical incident-ID rebind rejection, untrusted-data framing/escaping, and rendered context/tool-output bounds while keeping valid external free text untrusted.
- Prompt-injection content is treated as data; if the LLM nevertheless follows it, independent controls still prevent unauthorized tool/network actions.
- Egress restrictions are verified at the actual Harness runtime boundary, including the direct-to-MCP bypass probe.
- Audit reliably records relevant events and clearly distinguishes generated, queued, and durably persisted events.
- Audit independence is demonstrated as a detective control; it is not required to block the controlled probe.
- Each layer has a repeatable test with other layers selectively disabled in a controlled test environment.
- The test report identifies the disabled layers, the active enforcement point, the attempted probe, and the observed result.

## 14. Toggle and test-mode convention

**Proposed MVP convention:**

```env
# Empty means all six layers are enabled.
DISABLE_LAYERS=

# Example: controlled independence test only
DISABLE_LAYERS=identity,input_trust,tool_policy
```

Stable layer identifiers:

| Identifier | Layer |
|---|---|
| `identity` | Layer 1 — Identity & Authentication |
| `input_trust` | Layer 2 — Input Trust Boundary |
| `tool_policy` | Layer 3 — Tool Execution Policy |
| `network_egress` | Layer 4 — Network Egress Policy |
| `audit` | Layer 5 — Logging & Audit Trail |

Rules:
- All layers are enabled by default.
- Only the test/operator configuration controls `DISABLE_LAYERS`; the Agent/LLM cannot change it.
- Unknown identifiers or malformed configuration cause an explicit startup/configuration error; they must not silently disable or enable controls.
- A toggle disables only the named layer's enforcement/recording behavior for the isolated test. It must not disable unrelated components or silently bypass other layers.
- Test-mode configuration must be visibly separated from normal runtime configuration and must not be exposed as an Agent tool or API.
- Tests must run in an isolated local environment with synthetic data. Never expose a layer-disable mechanism in a production deployment.
- Layer 2 toggle affects only Layer 2-specific Harness trust-boundary protections (canonical `incident_id` rebind check, untrusted-data framing/escaping, and rendered context/tool-output bounds). It does not disable always-on baseline Alert Contract validation or external Layer 3/4 controls.
- Layer 3 toggle disables the policy decision being tested but does not create a network route around Layer 4.
- `network_egress` is an operator/test-runner selection only. Disabling Layer 4 must be performed externally at the actual network enforcement point (for example, by a verified Compose overlay/profile or a script that changes the firewall/proxy/sandbox rule). A Compose profile is valid only if it demonstrably changes that enforcement point.
- Harness must not read this toggle and disable its own egress checks, modify firewall/proxy rules, or create a direct network route. The layer-disable operation is outside the Harness process, isolated to synthetic local tests, and recorded in `TRACE.md`.
- **Layer 5 disabled, Layer 3 enabled:** audit recording is disabled for the controlled test. A `restart_service` request without a verifiable durable Audit ACK must still be denied by Layer 3. Separately, use a safe non-restart operation to demonstrate that no durable Audit record is produced while Layer 5 is disabled.
- **Layer 5 enabled, Layers 1–4 disabled:** demonstrate Layer 5's independent detective function with a safe, non-destructive probe and verify that Audit durably records the actor, action, decision/result, timestamp, and incident context. Do not use `restart` for this test; it is unnecessary and destructive, not because Layer 3's ACK rule remains active (Layer 3 is disabled in this isolation test).

## 15. Open decisions and verification items

1. Confirm exact scenario fixtures, thresholds, and expected findings.
2. Use the hackathon Token Factory as the MVP LLM endpoint, configured through `TF_BASE_URL` and `TF_API_KEY` and accessed via the provider-neutral OpenAI-compatible LLM Adapter. Perform a focused compatibility check for authentication, structured tool calling, response normalization, error handling, and timeouts; do not run a broad provider comparison. Select/configure the model available through Token Factory as an implementation detail.
3. Complete the OpenShell 0.1.12 time-box and choose OpenShell or the Docker Compose + external firewall/proxy fallback based on observed enforcement.
4. Complete the Wave 2 Identity / Credential Contract and select the concrete local credential provisioning/injection mechanism.
5. Complete the Wave 2 Audit Event/ACK and Approval contracts; select minimal protected Audit storage and verify the durable-ACK behavior.
6. Confirm the operator/test-runner mechanism that externally enables/disables Layer 4 at its actual enforcement point; Harness must not control it.
7. Implement and verify the operator-only `DISABLE_LAYERS` test runner, including external Layer 4 switching and evidence capture.
8. Confirm exact diagnostic prerequisite, cooldown, approval-token lifetime, and trusted-state source for restart authorization.
9. Confirm challenge-specific deliverables against the current official guide before final submission.

## 16. Status

This document captures the current design baseline for team review. It does not claim implementation, successful security enforcement, or test completion. Proposed values and mechanisms remain subject to teammate review and technical verification.
