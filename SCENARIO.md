# Scenario card — Challenge#5 (required)

**Judges expect a team-invented background story and a specific use case** — which agent/workflow you are hardening and why those layers matter. Synthetic data only — no real secrets.

1. **Background story** (who / where / what is at stake):
   Orbita Cloud is a fictional multi-tenant SaaS company. Its on-call engineering team is small and gets paged constantly, so they built **Watchtower**, an AI incident-response agent that investigates synthetic alerts affecting a single scoped service, `payment-worker`. Watchtower gathers read-only logs, diagnostics, and allowlisted operational configuration to triage incidents and prepare structured reports for human on-call engineers. In the target design, Watchtower will also support a heavily gated `restart_service` capability requiring explicit human approval, deterministic policy preconditions, and a durable Audit ACK. A compromised or manipulated Watchtower is therefore a real availability and confidentiality risk: if its boundaries fail, an attacker could misuse tool calls, pivot to unauthorized services, exfiltrate sensitive configuration or credentials, or trigger an unauthorized service restart.

2. **Use case** (the concrete workflow you are securing):
   When the Monitoring System detects an anomaly on `payment-worker` (synthetic scenarios: `service_unavailable`, `high_error_rate`, `high_latency`, `resource_pressure`), it emits a structured alert. Watchtower's Harness validates the alert, binds an immutable canonical internal `incident_id`, constructs trust-labelled context, and runs a bounded LLM investigation loop using strictly **4 declared tools** — `query_logs`, `run_diagnostic`, `read_config`, and `restart_service` — along the single mandatory mediation path:

   ```text
   Harness -> Policy Enforcement -> MCP Gateway -> Tool Backend -> Payment Worker Simulation
   ```

   Watchtower never executes arbitrary shell commands, never accesses the host filesystem directly, and never talks directly to the underlying microservice or MCP Gateway. In the current Wave 1 baseline, only the three read-only tools are enabled; `restart_service` remains strictly blocked/denied across Harness, Policy Enforcement, and Tool Backend until Wave 2 Human Approval and Layer 5 durable Audit ACK are implemented and verified.

3. **Sector / org type:**
   B2B SaaS infrastructure / platform engineering — specifically the on-call / site-reliability function of a cloud services provider.

4. **What fails without defense-in-depth (threat model):**
   Without independent security layers around Watchtower:
   - Unauthenticated or cross-role callers could invoke Policy Enforcement, MCP Gateway, or Tool Backend directly.
   - Malformed alerts, spoofed/rebound `incident_id` values, or prompt-injection payloads hidden inside alert descriptions, logs, or tool outputs could manipulate the LLM into requesting unauthorized tools or targeting other services.
   - An LLM tool request treated as authorization could trigger unauthorized actions (`restart_service`, wrong-service queries, or invalid arguments).
   - A compromised Harness runtime could bypass Policy Enforcement and connect directly to MCP Gateway or exfiltrate operational data to an arbitrary external host.
   - Without an independent passive Audit Service and durable ACK, unauthorized or failed actions could leave no tamper-resistant forensic trail, and sensitive restarts could occur unrecorded.

5. **Layer map** (the agreed five independent Watchtower layers, aligned with `docs/WATCHTOWER_DESIGN.md` and `watchtower/contracts/toggle_redteam.md`):
   1. **Layer 1 — Identity & Authentication (`identity`):** Distinct per-caller 64-hex bearer tokens authenticate every service hop (`harness -> policy_enforcement -> mcp_gateway -> tool_backend`), rejecting missing, default, or cross-role credentials. *(Implemented on Policy/Gateway/Backend/Harness; Wave 2 `identity_contract.md` freeze and Audit/Approval edges pending.)*
   2. **Layer 2 — Input Trust Boundary (`input_trust`):** Always-on baseline Alert Contract schema/scope validation at Harness ingress, plus toggleable Layer 2-specific trust-boundary protections: canonical `incident_id` rebind check, explicit untrusted-data framing/delimiter escaping (alerts and tool outputs), and rendered context/tool-output bounds (Option A approved by Owner A & Owner B). *(Implemented and unit/E2E-tested; `L2-ISO-01` and `L2-XL3-01` recorded in `TRACE.md`.)*
   3. **Layer 3 — Tool Execution Policy (`tool_policy`):** Independent default-deny Policy Enforcement service before MCP Gateway validating tool allowlist, argument names, `payment-worker` service scope, and strict `EXECUTED` outcome semantics; Human Approval for `restart_service` lives inside Layer 3. *(Read-only path implemented and probed; Wave 2 approval, deterministic restart preconditions, and Audit ACK enforcement pending.)*
   4. **Layer 4 — Network Egress Policy (`network_egress`):** External default-deny egress control constraining the actual Harness runtime from outside the Harness process so direct `Harness -> MCP Gateway` bypass and unauthorized external egress are blocked while the legitimate `Policy Enforcement -> MCP Gateway` route works. *(Planned — WP7 not yet implemented.)*
   5. **Layer 5 — Logging & Audit (`audit`):** Independent passive Audit Service with dedicated protected durable storage, secret redaction before persistence, and durable ACK returned only after confirmed persistence (consumed by Layer 3 as a fail-closed prerequisite before `restart_service`). *(Planned — WP8 not yet implemented.)*

   *Note on redaction:* Secret redaction (`read_config` classifying restricted keys like `DB_PASSWORD` / `AWS_ACCESS_KEY_ID` by name only without returning values, plus credential redaction in client/audit paths) is enforced within Tool Backend and Audit rather than counted as a separate sixth security layer.

6. **Most critical layer for this sector** and why:
   **Layer 3 (Tool Execution Policy)** is the most critical control for Orbita Cloud. Watchtower's core operational risk is that an LLM exposed to untrusted telemetry can be steered into requesting an availability-impacting or out-of-scope action (`restart_service`, wrong-service queries, or abusive parameters). Because an LLM tool call is always treated as an untrusted request—never authorization—an independent, default-deny Policy Enforcement service outside the Harness is what enforces closed tool allowlists, strict `payment-worker` scope, and (in Wave 2) authenticated one-time Human Approval, deterministic preconditions, and durable Audit ACK before any restart can occur.

7. **Layer you knowingly treat as non-sufficient on its own** (honesty counts):
   **Layer 2 (Input Trust Boundary)** is explicitly not relied upon as a standalone guarantee against semantic prompt injection. Deterministic ingress validation, immutable canonical `incident_id` binding, and untrusted-data framing/escaping harden the Harness boundary and prevent structural breakout, but a sufficiently crafted natural-language prompt inside valid operational text can still influence model behavior. That is why Watchtower enforces independent downstream controls: Layer 3 (Tool Execution Policy) rejects unauthorized tool calls regardless of what the LLM requests, Layer 4 (Network Egress Policy, planned in WP7) prevents direct Harness-to-MCP bypass or external exfiltration, and Layer 5 (Logging & Audit, planned in WP8) provides independent detective visibility.
