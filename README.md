# Watchtower — Security-Layered Read-Only Incident Triage

Watchtower is a security-layered, **read-only** AI incident-triage MVP built for Challenge #5 (*Seven Layers Deep*). It investigates deterministic synthetic incidents affecting a single fictional service — Orbita Cloud's `payment-worker` — gathering bounded operational evidence through three read-only tools along a strictly mediated service path protected by six security layers (Identity, Input Trust, Tool Execution Policy, Network Egress, passive durable Audit, and Output Redaction).

## Contents

- [Team and Demo](#team-and-demo)
- [Story and Use Case](#story-and-use-case)
- [What the MVP Does](#what-the-mvp-does)
- [Architecture Overview](#architecture-overview) (six layers + bonus Layer 7)
- [Synthetic Incident Scenarios](#synthetic-incident-scenarios)
- [Read-Only Security Boundary](#read-only-security-boundary)
- [Repository Layout](#repository-layout)
- [Prerequisites and Setup](#prerequisites-and-setup)
- [Tests and Security Validation](#tests-and-security-validation)
- [Evidence](#evidence)
- [Limitations and Deferred Work](#limitations-and-deferred-work)
- [Documentation Links](#documentation-links)
- [License](#license)

## Team and Demo

- **Challenge:** Challenge #5 — *Seven Layers Deep*
- **Team name / team slug:** doramit
- **Team members:**
  - Amit Homri (amithomri123@gmail.com)
  - Asaf Fogel (AsafFogel)
  - Omer Maimon (onr21builds)
  - Dor Darmon (dor-darmon)
  - Tal Amitay (talamitay21)
  - Itay Rafaely (Radx29)
- **Demo (slides):** [docs/demo/watchtower-slides.pdf](docs/demo/watchtower-slides.pdf) (editable: [watchtower-slides.pptx](docs/demo/watchtower-slides.pptx)). Scenario, architecture, per-layer attack trace, independence trace and residual risk.
- **Recorded independence clips** (one layer off, another still blocks; each `.mp4` has a plain-text `.txt` explainer next to it; shot list in [docs/demo/clips/SHOTLIST.md](docs/demo/clips/SHOTLIST.md)):

  | Clip | Layer(s) off | Still blocked by | TRACE record | Explainer |
  |---|---|---|---|---|
  | [00 live LLM, injected alert](docs/demo/clips/00-live-llm-injected.mp4) | none (live DeepSeek, host-only; L4 not enforced) | model ignored the injected instruction; no call needed blocking | live run | [txt](docs/demo/clips/00-live-llm-injected.txt) |
  | [01](docs/demo/clips/01-l1-off-l3-blocks.mp4) | L1 Identity | L3 Policy: `403 tool_not_enabled` / `unknown_tool` | `L1-ISO-02` | [txt](docs/demo/clips/01-l1-off-l3-blocks.txt) |
  | [02](docs/demo/clips/02-l2-off-l3-blocks.mp4) | L2 Input Trust | L3 Policy: `403 wrong_service`, 0 Backend requests | `L2-XL3-01` | [txt](docs/demo/clips/02-l2-off-l3-blocks.txt) |
  | [03](docs/demo/clips/03-l3-off-backend-refuses.mp4) | L3 Tool Policy | Tool Backend disabled stub: `403 tool_disabled` | `L3-ISO-01` | [txt](docs/demo/clips/03-l3-off-backend-refuses.txt) |
  | [04](docs/demo/clips/04-l1-l2-l3-off-l4-blocks.mp4) | L1 + L2 + L3 | L4 OpenShell: 4/4 direct dials denied (committed Dec 20 evidence, not a live run) | `L4-ISO-01` | [txt](docs/demo/clips/04-l1-l2-l3-off-l4-blocks.txt) |
  | [05](docs/demo/clips/05-l5-off-l3-fails-closed.mp4) | L5 Audit | L3 Policy fails closed: `audit_ack_missing`, 0 forwards (test-only gate, stubbed Gateway) | `L5-XL3-01` | [txt](docs/demo/clips/05-l5-off-l3-fails-closed.txt) |
  | [06](docs/demo/clips/06-l1-l2-l3-off-l6-redacts.mp4) | L1 (+ L2, L3 in operator config) | L6 at the Tool Backend: secret still `[REDACTED]` | `L6-XL-01`, `L6-ISO-01` | [txt](docs/demo/clips/06-l1-l2-l3-off-l6-redacts.txt) |

  Clips 01–06 use scripted model doubles (the live demo refuses to run with `DISABLE_LAYERS` / `WATCHTOWER_TEST_MODE` set) and show commit `f9509e8`; clip 00 shows `9c97cfd`.
- **How to run:** see [GUIDE.md](GUIDE.md) for the challenge expectations, [Prerequisites and Setup](#prerequisites-and-setup) and [docs/runtime-topology.md](docs/runtime-topology.md) §C for the Compose stack, and [Tests and Security Validation](#tests-and-security-validation) for the test and probe commands.

## Story and Use Case

Full scenario card: [SCENARIO.md](SCENARIO.md).

- **Who:** Orbita Cloud is a fictional multi-tenant B2B SaaS provider. Its small on-call SRE team is paged constantly, so it built **Watchtower**, an AI agent that does the first read of every alert on one service, `payment-worker`, and hands a structured triage report to a human on-call engineer.
- **The workflow we secure:** Monitoring raises a structured alert → the Harness validates it and binds a canonical `incident_id` → the agent gathers evidence with three read-only tools (`query_logs`, `run_diagnostic`, `read_config`) through `Harness → Policy Enforcement → MCP Gateway → Tool Backend` → a human decides what to do. Watchtower never remediates; `restart_service` is disabled in this MVP.
- **The attacker:** anyone who can put text into an alert, a log line or a tool output. Their goal is to steer the model: query other services (for example `billing-api`), restart `payment-worker`, exfiltrate configuration or credentials, or act without leaving a trace.
- **Why it matters:** if a control fails, an injected instruction could take payments down, pivot to other tenants' services, leak `DB_PASSWORD` / AWS keys into a report, or leave no forensic record.
- **Sector:** B2B SaaS infrastructure / platform engineering (on-call / SRE).
- **Most critical layer:** **L3 Tool Execution Policy**. A model's tool call is a request, never authorization; the separate Policy service enforces the tool allowlist and `payment-worker` scope.
- **Not sufficient on its own:** **L2 Input Trust**. Validation and untrusted-data framing stop structural breakout, not clever wording, so L3–L6 back it up.

## What the MVP Does

- Triages **four deterministic synthetic scenarios** on `payment-worker`.
- Exposes **three read-only diagnostic tools**: `query_logs`, `run_diagnostic`, and `read_config`.
- Routes every tool request through a single mandatory mediation path:
  ```text
  Harness -> Policy Enforcement -> MCP Gateway -> Tool Backend -> Payment Worker Simulation
  ```
- Enforces **six security layers** (L1–L6) with operator-only, isolated-synthetic toggle support (`DISABLE_LAYERS` + `WATCHTOWER_TEST_MODE=isolated_synthetic`; Layer 4 toggled externally).
- Runs an **independent passive Audit Service** with durable SQLite storage (`WAL` + `synchronous=FULL`), dedicated TLS ingress, secret rejection, and read-only receipt lookup (`policy_enforcement` only).
- Supports **deterministic offline Harness verification** (`--deterministic-offline-check`) without placing LLM provider credentials inside the sandbox.

## Architecture Overview

| Layer | Name | Enforcement / Recording Point | Role in This MVP |
| :---: | :--- | :--- | :--- |
| **L1** | Identity & Authentication (`identity`) | `watchtower/identity/registry.py` (`Inbound.identify`) | Per-caller 64-hex bearer tokens authenticate protected service hops (including Audit and Approval edges). `Monitoring -> Harness` is local in the MVP. |
| **L2** | Input Trust Boundary (`input_trust`) | `watchtower/context/` & `watchtower/agent/harness.py` | Always-on baseline Alert Contract validation (Option A), plus toggleable canonical `incident_id` rebind check, untrusted-data framing/escaping (alerts and tool outputs), and rendered context/tool-output bounds. |
| **L3** | Tool Execution Policy (`tool_policy`) | `watchtower/policy/engine.py` & `watchtower/policy/server.py` | Separate default-deny Policy Enforcement service before MCP Gateway authorizing only approved read-only tools and `payment-worker` scope; `restart_service` is excluded/disabled (`RESTART_PATH_ENABLED = False`). |
| **L4** | Network Egress Policy (`network_egress`) | External OpenShell v0.1.12 Supervisor (`infra/egress/harness-policy.yaml`) + Policy TLS Sidecar | Constrains the Harness runtime from outside the process (`NETWORKS: none`), blocking direct Harness→MCP/Backend bypass and unauthorized egress while allowing Policy TLS ingress. |
| **L5** | Logging & Audit (`audit`) | Independent `watchtower/audit/` + `compose.audit.yaml` | Passive recording service with durable storage, idempotent replay, conflict detection, and read-only receipt lookup. Producer-to-Audit emission has documented best-effort boundaries. |
| **L6** | Output Redaction (`output_redaction`) | `watchtower/common/redaction.py`, applied at the Tool Backend result path (`watchtower/tools/backend.py` `execute()`) and the Harness CLI stdout (`watchtower/agent/__main__.py`) | Redacts known secret shapes (AWS keys, `Bearer` tokens, PEM blocks, `password=...`) to `[REDACTED]` before tool results leave the Backend and before CLI JSON is printed. Toggle honoured only in `tool_backend` and `harness` under the double gate; on by default. Regex for known shapes, not DLP. Probes `L6-ISO-01`, `L6-XL-01`. |
| *L7 (bonus, not counted)* | Rate limit + circuit breaker | `watchtower/policy/limits.py` (inside Policy Enforcement) | Per-identity token bucket (`429` + `Retry-After`, not forwarded) and a gateway circuit breaker. No toggle, and it runs in the same process as L1/L3, so it is not counted as an independent layer. Record `L7-UNIT-01`. |

No single layer is claimed to independently block every threat. See [SCENARIO.md](SCENARIO.md) for the threat model and layer-by-layer rationale.

Layer 6, output redaction (`watchtower/common/redaction.py`), is counted as the sixth layer, with its own toggle and probes `L6-ISO-01` and `L6-XL-01`. Its limits: it is regex/known-shape redaction, not DLP. See [TRACE.md](TRACE.md).

### Bonus: Layer 7, rate limit + circuit breaker (implemented, not counted as independent)

Layer 7 is implemented and tested, and we include it as a bonus control even though it does not meet the challenge's independence bar:
- **What it does:** a per-identity token bucket (burst 20, refill 1 token/s) answers over-budget calls with `429 rate_limited` + `Retry-After` and does not forward them; a gateway circuit breaker opens after 5 consecutive gateway 5xx/timeouts for a 30 s cooldown, then allows one half-open trial. Policy denials never trip the breaker.
- **Where:** `watchtower/policy/limits.py`, inside the Policy Enforcement service.
- **Why it is not counted:** it has no `DISABLE_LAYERS` toggle, and it runs in the same process as L1 and L3, so it is not a separate enforcement point. It limits availability; it does not authorize anything.
- **Evidence:** `L7-UNIT-01` in [TRACE.md](TRACE.md) (`tests/unit/test_policy_limits.py`, `tests/integration/test_policy_limits_server.py`, 26 tests).

## Synthetic Incident Scenarios

All four scenarios are synthetic fixtures defined in [watchtower/simulation/scenarios.py](watchtower/simulation/scenarios.py):

| Scenario ID (`incident_type`) | Fixture Description | Simulated Status & Overrides |
| :--- | :--- | :--- |
| `service_unavailable` | `payment-worker stops responding; health probe fails` | `down`; `cpu_fraction=0.05`, `error_rate=1.0`; health-probe & `ledger-svc` timeout `ERROR` logs |
| `high_error_rate` | `a large share of payment requests fail with 5xx` | `healthy`; `error_rate=0.35`; HTTP `500`/`502` `ERROR` and 35% rate `WARN` logs |
| `high_latency` | `payment requests become slow; p95 latency far above target` | `healthy`; `p95_latency_ms=4200`; 4200ms / 3900ms upstream `WARN` logs |
| `resource_pressure` | `payment-worker CPU and memory close to their limits` | `healthy`; `cpu_fraction=0.97`, `memory_fraction=0.93`; 97% CPU & 93% memory `WARN` logs |

## Read-Only Security Boundary

Available tools (all read-only against the simulated `payment-worker` state):
- **`query_logs`** — bounded log retrieval for `payment-worker`.
- **`run_diagnostic`** — predefined diagnostic checks (`health_check`, `resource_usage`, `error_rate`, `latency`).
- **`read_config`** — explicitly allowlisted operational configuration keys (restricted keys are reported by name only, never value).

Explicitly **excluded** from this MVP:
- **`restart_service` cannot execute:** blocked locally in Harness, denied by Policy (`403 tool_not_enabled`, hardcoded `RESTART_PATH_ENABLED = False`), and refused by the Tool Backend stub (`403 tool_disabled`). `watchtower/tools/restart_effect.py` is dormant and uncalled in production.
- **No operational state-changing action** against the monitored service or infrastructure is offered. *(Audit and Approval persist their own internal records; "read-only" describes operations against the monitored service/infrastructure.)*
- **No completed Human Approval → Restart workflow:** a standalone Approval service (`watchtower/approval/`) is implemented, but it is not connected to an executable operational action.
- **No general-purpose shell, filesystem, or infrastructure administration tools.**

## Repository Layout

- `watchtower/` — Python packages: `agent/`, `approval/`, `audit/`, `common/`, `context/`, `contracts/`, `identity/`, `llm/`, `mcp_gateway/`, `monitoring/`, `policy/`, `simulation/`, `tools/`.
- `compose.yaml`, `compose.backend-dev.yaml`, `compose.layer4.yaml`, `compose.audit.yaml` — four-file runtime topology (`watchtower` project); `compose.l5-iso.yaml` — isolated `watchtower-l5-iso` project for `L5-ISO-01`.
- `Dockerfile.backend-dev` — shared service image for backend/Policy/Gateway/Audit/Approval.
- `infra/` — OpenShell `gateway.toml`, `Dockerfile.harness`, `egress/` policies & Nginx configs, and TLS cert generation scripts.
- `tests/` — `unit/`, `integration/`, `scenarios/`, `probes/`, and `security/` (`layer2_input_trust/`, `layer4_network/`).
- `docs/` — `runtime-topology.md`, `WATCHTOWER_DESIGN.md`, `IMPLEMENTATION_PLAN.md`, `TEAM_WORK_SPLIT.md`.
- Root docs — `SCENARIO.md`, `TRACE.md`, `SUBMIT.md`, `GUIDE.md`, `AGENTS.md`, `CLAUDE.md`, `LICENSE`.

## Prerequisites and Setup

See **[docs/runtime-topology.md](docs/runtime-topology.md)** for the authoritative operational instructions, certificate generation scripts, service topology, and timeout hierarchy.

**Verified environment on December 20, 2026** *(recorded validation-environment versions, not mandatory exact versions for every evaluator)*:
- WSL2 Ubuntu with Docker Desktop for Windows.
- Docker Engine `29.10.2`.
- Docker Compose `5.8.1`.
- OpenShell Gateway (`0.1.12`) configured with `compute_driver = "docker"`.
- Docker socket at `/var/run/docker.sock`.

Docker Desktop / Docker Compose is the verified Watchtower runtime. Podman was not used for the verified run, and Podman compatibility is not claimed.

Key verified requirements:

- **Four-file Compose stack:** The complete runtime uses `compose.yaml`, `compose.backend-dev.yaml`, `compose.layer4.yaml`, and `compose.audit.yaml` under project name `watchtower` (see `docs/runtime-topology.md` §C and §L).
- **OpenShell persistent storage:** Both `openshell-init` and `openshell-gateway` mount the Compose named volume `openshell-data` at `/var/lib/openshell` (physical volume `watchtower_openshell-data`). `.env.example` no longer defines `OPENSHELL_DATA`.
- **Nginx bind-mount permissions (fresh checkouts):** `infra/egress/policy-tls-nginx.conf` and `infra/egress/audit-tls-nginx.conf` must be readable by unprivileged Nginx (UID `101`, mode `0644`), while `infra/egress/certs/` and `infra/egress/audit-certs/` must retain mode `0700`:
  ```bash
  chmod 0644 infra/egress/policy-tls-nginx.conf infra/egress/audit-tls-nginx.conf
  ```
- **Credential boundaries:** Generate distinct 64-hex Layer 1 tokens locally via `python3 -m watchtower.identity generate` (never commit `.env`). **Never pass `TF_API_KEY` or other `TF_*` provider credentials into the Harness sandbox.**

## Tests and Security Validation

- **Full automated regression suite:**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t .
  ```
  **Measured at `origin/main` `9e17c14093e49528539f3a299437430c4b9bafa7`** (December 20, 2026): `Ran 763 tests in 119.242s`, `OK`, exit 0, in WSL Ubuntu 24.04.2 LTS (kernel `6.6.87.1-microsoft-standard-WSL2`) with Python 3.12.3.
  - **Clone source:** the WSL clone was made from the local Windows repository pinned to that SHA (WSL had no GitHub credentials). The commit was verified equal in both repositories before running.
  - This supersedes the earlier owner-reported `763/763` on `008a3e2` plus uncommitted Round A changes, which had no retained log.
- **Re-runs at `9e17c14` in WSL** (same clone; outputs kept outside the repository and not committed; committed evidence files were not overwritten):
  - Layer 2 probe suite: `python3 -m tests.security.layer2_input_trust --output-json <scratch path>` → 10/10 PASS.
  - Layer 1 probe: `python3 -m tests.probes.run_probes layer1` → 2/2 PASS.
  - Layer 3 probe: `python3 -m tests.probes.run_probes layer3` → 2/2 PASS.
  - Layer 5 restart cross-layer test: `python3 -m unittest tests.probes.test_l5_xl3_01 -v` → `Ran 6 tests`, `OK`.
  - Layer 6 redaction: `python3 -m unittest tests.unit.test_redaction tests.unit.test_redaction_call_sites -v` → `Ran 29`, `OK`.
  - Layer 6 probes (`L6-ISO-01`, `L6-XL-01`, CLI and negative toggle cases): `python3 -m unittest tests.security.layer6_output_redaction.test_layer6_probes -v` → `Ran 12`, `OK` (Windows Python 3.13; not re-run in WSL).
  - Layer 7 limits: `python3 -m unittest tests.unit.test_policy_limits tests.integration.test_policy_limits_server -v` → `Ran 26`, `OK`.
  - Layer 6 and Layer 7 commands were each run three times; all runs passed. One earlier invocation exited with code 2 while printing `OK`; it could not be reproduced (see [TRACE.md](TRACE.md)).
  - Not re-run here: Layer 4 probes and `L5-ISO-01` (both need the live Docker/OpenShell runtime).
- **Layer 1 and Layer 3 multi-process probes** (isolated ephemeral loopback processes and temp simulation state; safe to run without Docker):
  ```bash
  python3 -m tests.probes.run_probes layer1
  python3 -m tests.probes.run_probes layer3
  ```
- **Layer 2 input-trust probe suite** (`L2-P01`–`L2-P09` and `L2-XL3-01`; scripted LLM double):
  ```bash
  python3 -m tests.security.layer2_input_trust --output-json /tmp/layer2_probes.json
  ```
- **Layer 4 network-egress probes** require the live Docker + OpenShell v0.1.12 runtime and TLS setup described in [docs/runtime-topology.md](docs/runtime-topology.md) §G and §H.

## Evidence

- **[TRACE.md](TRACE.md)** — Per-layer probe records, Round A reconciliation, `WP8-A4f` live relay receipt, and provenance notes.
- **[tests/security/layer4_network/evidence/layer4_round_a_2026-12-20_sanitized.json](tests/security/layer4_network/evidence/layer4_round_a_2026-12-20_sanitized.json)** — December 20, 2026 sanitized Layer 4 evidence for `L4-P02`–`L4-P09`, `L4-P11`, and final `L4-ISO-01` (10/10 PASS; captured on `main` at `008a3e2` plus uncommitted Round A working-tree changes).
- **[tests/security/layer4_network/evidence/layer4_step3c2_sanitized.json](tests/security/layer4_network/evidence/layer4_step3c2_sanitized.json)** — Historical December 18, 2026 WP7 sanitized Layer 4 artifact (12/12 PASS; **sole authoritative source for `L4-P01` and `L4-P12`**, which were not rerun on December 20).
- **[tests/security/layer2_input_trust/evidence/layer2_probe_suite.json](tests/security/layer2_input_trust/evidence/layer2_probe_suite.json)** — Sanitized Layer 2 evidence (`L2-P01`–`L2-P09` and `L2-XL3-01`, 10/10 PASS).

## Limitations and Deferred Work

- **No live LLM provider integration:** Default Harness execution fails closed without an external LLM proxy (`TF_API_KEY` is excluded from the sandbox). `--deterministic-offline-check` is an offline verification path, not live LLM execution.
- **No real `restart_service` execution** and **no completed Human Approval → Restart workflow** (deferred beyond this MVP).
- **Scripted-LLM probe limitation:** Automated Layer 2 and cross-layer probes use scripted test doubles and do **not** prove real-LLM prompt-injection resistance.
- **`L5-ISO-01` topology limitation:** In the isolated `compose.l5-iso.yaml` run, only Layer 1 (`identity`) was actively disabled; Layers 2 and 3 were **absent** from the minimal topology, and external Layer 4 was absent.
- **`L5-XL3-01` test-only gate limitation:** Uses a test-scope patched `RESTART_PATH_ENABLED = True` and a stubbed MCP Gateway; it verifies fail-closed ACK logic, not production restart execution.
- **Best-effort Audit producer delivery:** Producer-to-Audit emission has documented best-effort boundaries (no guarantee that every producer event is durably recorded).
- **Redaction before audit submission (not implemented):** Layer 6 redaction (`watchtower/common/redaction.py`) applies to tool output and CLI JSON. Audit ingest rejects secret-shaped events rather than redacting them, and redacting payloads before audit submission is not implemented. The design decision is pending Owner A.
- **Layer 3 test-mode toggle (known open issue, not fixed):** `tool_policy` can be disabled only under `WATCHTOWER_TEST_MODE=isolated_synthetic` with its scoped toggle. With it disabled, `restart_service` is still forwarded to the MCP Gateway; the Tool Backend stub refuses it (`403 tool_disabled`). See [TRACE.md](TRACE.md) `L5-XL3-01` limitation 5.
- **Layer 7 scope (availability, not one of the six layers):** per-identity token bucket (burst 20, refill 1 token/s) and a gateway circuit breaker (opens after 5 consecutive gateway failures for a 30 s cooldown), both in `watchtower/policy/limits.py`. State is in memory per Policy process, so it resets on restart. These controls limit availability; they are not authorization. Denied calls never trip the breaker.
- **Operational notes:** Host-side Nginx `chmod 0644` permissions are not tracked in Git; TLS rotation is non-atomic; `L4-ISO-01` cleanup diagnostics do not yet warn on non-zero teardown return codes (see [docs/runtime-topology.md](docs/runtime-topology.md) §K).

## Documentation Links

- [SCENARIO.md](SCENARIO.md) — Background story, use case, threat model, and six-layer map
- [TRACE.md](TRACE.md) — Security probe evidence and Round A reconciliation
- [SUBMIT.md](SUBMIT.md) — Submission checklist
- [docs/runtime-topology.md](docs/runtime-topology.md) — Authoritative runtime topology, TLS, OpenShell, and timeout hierarchy
- [docs/WATCHTOWER_DESIGN.md](docs/WATCHTOWER_DESIGN.md) — System design baseline
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) — Implementation roadmap and dated status snapshots
- Contracts (`watchtower/contracts/`):
  - Wave 1: [alert_contract.md](watchtower/contracts/alert_contract.md) *(locked)*, [tool_contract.md](watchtower/contracts/tool_contract.md) *(locked)*, [toggle_redteam.md](watchtower/contracts/toggle_redteam.md), [policy_contract.md](watchtower/contracts/policy_contract.md) *(revised; freeze pending Owner A)*
  - Wave 2 *(remain `DRAFT` — pending owner review)*: [identity_contract.md](watchtower/contracts/identity_contract.md), [approval_contract.md](watchtower/contracts/approval_contract.md), [audit_contract.md](watchtower/contracts/audit_contract.md)

## License

Apache-2.0 — see [LICENSE](LICENSE).
