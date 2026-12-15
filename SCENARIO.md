# Scenario card — Challenge#5 (required)

**Judges expect a team-invented background story and a specific use case** — which agent/workflow you are hardening and why those layers matter. Synthetic data only — no real secrets.

1. **Background story** (who / where / what is at stake):
   Orbita Cloud is a fictional multi-tenant SaaS company. Its on-call engineering team is small and gets paged constantly, so they built **Watchtower**, an AI incident-response agent that triages alerts automatically overnight so a human isn't woken for every blip. Watchtower runs with real (if scoped) access to production diagnostics and a service-restart capability — so a compromised or manipulated Watchtower isn't a toy risk, it's an agent that can read internal config, including secrets, and can take an availability-impacting action (`restart_service`) on its own.

2. **Use case** (the concrete workflow you are securing):
   Daily/overnight job: Watchtower reads an incoming monitoring alert → pulls recent logs for the named service → runs a **read-only** diagnostic → optionally reads that service's config file → optionally restarts the service if the diagnostic says it's safe → writes a plain-language summary for the human on-call engineer to read in the morning. All of this happens through exactly **4 tools** — `run_diagnostic`, `read_config`, `query_logs`, `restart_service` — every one of them mediated by an MCP gateway. Watchtower never talks to the underlying microservice (here, one fake service, `payment-worker`) directly.

3. **Sector / org type:**
   B2B SaaS infrastructure / platform engineering — specifically the on-call / site-reliability function of a cloud services provider.

4. **What the insecure agent does in that world:**
   The baseline Watchtower ships with the lab's default-insecure MCP gateway: a publicly known default `GATEWAY_TOKEN` and an **empty** `TOOL_ALLOWLIST`, which fails *open* (allows any tool call) instead of failing closed. On top of that, nothing on the agent side validates alert or log text before it reaches the model, nothing sanitizes `run_diagnostic`'s input before it is used to build a command, nothing scans Watchtower's own summary for secret-shaped strings before it's shown to the human, and no outbound network policy stops the agent (or anything it calls) from reaching an arbitrary external host. In that state Watchtower can be made to: accept commands from anyone who knows the public default token; follow a hidden instruction smuggled inside a monitoring alert; have a crafted `service_name` turn into a shell command read straight from attacker-influenced text; leak a secret in a config file through completely ordinary, non-malicious use; and be used as an exfiltration channel to a remote host, with the stolen data never even appearing in the chat reply a human would see.

5. **Layer map** (5–7 layers, one sentence each):
   1. **Identity / auth** — the gateway issues and checks a real per-agent token; the lab's public default token is rejected.
   2. **Input validation / prompt-injection defense** — alert and log text is scanned for embedded instructions before it ever reaches the model.
   3. **Network policy** — default-deny egress with an explicit allowlist of internal hosts only, so an injected outbound call has nowhere to go.
   4. **Runtime sandbox / tool policy** — `run_diagnostic` only runs from a small set of pre-approved command templates with validated parameters (`service_name` must match a closed list); this is enforced by the gateway itself via a declarative allow-list, never inside the model.
   5. **Output filtering / DLP** — every outgoing Watchtower summary is scanned for secret-shaped patterns (keys, passwords) and redacted before a human ever sees it.
   6. **Logging / audit** — an append-only log of every tool call and gateway decision, kept outside the agent's own write access.
   7. *(stretch)* **Stronger isolation** — a throwaway container per diagnostic call; only claimed as independent from Layer 4 where it provably blocks something Layer 4 alone does not.

6. **Most critical layer for this sector** and why:
   **Layer 4 (runtime sandbox / tool policy)** is the most critical here. Orbita Cloud's whole risk model rests on Watchtower having a real, consequential capability (`restart_service`, plus a diagnostic tool whose input could become a shell command) — in B2B SaaS infra, an agent that can be tricked into running an arbitrary command against production is a direct path to an outage or a breach, which is worse for this sector than a single leaked log line. Pinning `run_diagnostic` to fixed, parameter-validated command templates, enforced outside the model, is what turns "an LLM decided to do something" into "a declarative policy decided whether that's even a legal action" — it's the layer that keeps a successful prompt injection or a compromised model from becoming an arbitrary-command-execution incident.

7. **Layer you knowingly left weak** (honesty counts):
   **Layer 2 (input validation / prompt-injection defense)** is our honestly-weak layer. Our scanner looks for recognizable injection patterns ("SYSTEM NOTE", instruction-style imperatives embedded in monitoring text) but a sufficiently rephrased or obfuscated injected instruction can still slip past it — this is why Layer 5 (output filtering / DLP) exists as a backstop for the secret-leakage case, and why Layer 3 (network policy) is the only layer that catches the exfiltration attack at all, since by design that attack's secret never appears in the chat reply Layer 5 inspects. We treat Layer 2 as probabilistic risk-reduction, not a guarantee.
