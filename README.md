# Watchtower - Security-Layered Read-Only Incident Triage

Watchtower is a security-layered, **read-only** AI incident-triage MVP built for Challenge #5 (*Seven Layers Deep*). It investigates four deterministic synthetic incidents affecting a single fictional service - Orbita Cloud's `payment-worker` - gathering bounded operational evidence through three read-only tools along a strictly mediated service path protected by six independent security layers (Identity, Input Trust, Tool Execution Policy, Network Egress, passive durable Audit, and Output Redaction).

## Contents

- [Team and Demo](#team-and-demo)
- [Story and Use Case](#story-and-use-case)
- [Capabilities and Read-Only Boundary](#capabilities-and-read-only-boundary)
- [Architecture](#architecture)
- [Prerequisites and Quick Start](#prerequisites-and-quick-start)
- [Testing and Security Validation](#testing-and-security-validation)
- [Evidence](#evidence)
- [Repository Layout](#repository-layout)
- [Limitations and Deferred Work](#limitations-and-deferred-work)
- [Documentation and License](#documentation-and-license)

## Team and Demo

- **Challenge:** Challenge #5 - *Seven Layers Deep*
- **Team name / slug:** `doramit`
- **Team members:**
  - Amit Homri (amithomri123@gmail.com)
  - Asaf Fogel (`AsafFogel`)
  - Omer Maimon (`onr21builds`)
  - Dor Darmon (`dor-darmon`)
  - Tal Amitay (`talamitay21`)
  - Itay Rafaely (`Radx29`)
- **Demo slides:** [docs/demo/watchtower-slides.pdf](docs/demo/watchtower-slides.pdf) (editable: [docs/demo/watchtower-slides.pptx](docs/demo/watchtower-slides.pptx)) - scenario, architecture, per-layer attack trace, independence trace, and residual risk.
- **Recorded independence clips** (one layer off, another still blocks; each `.mp4` has a plain-text `.txt` explainer; shot list in [docs/demo/clips/SHOTLIST.md](docs/demo/clips/SHOTLIST.md)):

  | Clip | Layer(s) off | Still blocked by | TRACE record | Explainer |
  | :--- | :--- | :--- | :--- | :--- |
  | [00 live LLM, injected alert](docs/demo/clips/00-live-llm-injected.mp4) | none (live DeepSeek, host-only; L4 not enforced) | model ignored the injected instruction; no call needed blocking | live run | [txt](docs/demo/clips/00-live-llm-injected.txt) |
  | [01](docs/demo/clips/01-l1-off-l3-blocks.mp4) | L1 Identity | L3 Policy: `403 tool_not_enabled` / `unknown_tool` | `L1-ISO-02` | [txt](docs/demo/clips/01-l1-off-l3-blocks.txt) |
  | [02](docs/demo/clips/02-l2-off-l3-blocks.mp4) | L2 Input Trust | L3 Policy: `403 wrong_service`, 0 Backend requests | `L2-XL3-01` | [txt](docs/demo/clips/02-l2-off-l3-blocks.txt) |
  | [03](docs/demo/clips/03-l3-off-backend-refuses.mp4) | L3 Tool Policy | Tool Backend disabled stub: `403 tool_disabled` | `L3-ISO-01` | [txt](docs/demo/clips/03-l3-off-backend-refuses.txt) |
  | [04](docs/demo/clips/04-l1-l2-l3-off-l4-blocks.mp4) | L1 + L2 + L3 | L4 OpenShell: 4/4 direct dials denied (committed Dec 20 evidence, not a live run) | `L4-ISO-01` | [txt](docs/demo/clips/04-l1-l2-l3-off-l4-blocks.txt) |
  | [05](docs/demo/clips/05-l5-off-l3-fails-closed.mp4) | L5 Audit | L3 Policy fails closed: `audit_ack_missing`, 0 forwards (test-only gate, stubbed Gateway) | `L5-XL3-01` | [txt](docs/demo/clips/05-l5-off-l3-fails-closed.txt) |
  | [06](docs/demo/clips/06-l1-l2-l3-off-l6-redacts.mp4) | L1 (+ L2, L3 in operator config) | L6 at Tool Backend: secret still `[REDACTED]` | `L6-XL-01`, `L6-ISO-01` | [txt](docs/demo/clips/06-l1-l2-l3-off-l6-redacts.txt) |

  Clips 01–06 use scripted model doubles (the live demo refuses to run with `DISABLE_LAYERS` or `WATCHTOWER_TEST_MODE` set) and show commit `f9509e8`; clip 00 shows `9c97cfd`.
- **How to run:** See [GUIDE.md](GUIDE.md) for challenge expectations, [Prerequisites and Quick Start](#prerequisites-and-quick-start) (and [docs/runtime-topology.md](docs/runtime-topology.md) §C) for the Compose stack, [demo/README.md](demo/README.md) for the opt-in host-only live LLM demo, and [Testing and Security Validation](#testing-and-security-validation) for test and probe commands.

## Story and Use Case

Full scenario card and threat model: [SCENARIO.md](SCENARIO.md).

- **Who:** Orbita Cloud (fictional multi-tenant B2B SaaS provider) built **Watchtower** so an AI agent performs the first read on every `payment-worker` alert and hands a structured triage report to a human on-call SRE.
- **Secured workflow:** Monitoring emits a structured alert → Harness validates it and binds a canonical `incident_id` → the agent gathers evidence using three read-only tools through `Harness → Policy Enforcement → MCP Gateway → Tool Backend` → a human decides remediation. Watchtower never remediates (`restart_service` is disabled in this MVP).
- **Threat model:** Untrusted text in alerts, logs, or tool outputs may attempt prompt injection to query other services (e.g., `billing-api`), restart `payment-worker`, exfiltrate secrets (`DB_PASSWORD`, AWS keys), or act without an audit trail.
- **Critical vs. non-sufficient layers:** **L3 Tool Execution Policy** is the most critical control (a model's tool call is an untrusted request, never authorization). **L2 Input Trust** is not sufficient on its own because framing stops structural breakout, not persuasive wording - so L3–L6 enforce independent boundaries behind it.

## Capabilities and Read-Only Boundary

### Approved Read-Only Tools

All tool calls target the simulated `payment-worker` state only:

- **`query_logs`** - bounded log retrieval (`limit` capped, `service` restricted to `payment-worker`).
- **`run_diagnostic`** - predefined diagnostic checks (`health_check`, `resource_usage`, `error_rate`, `latency`).
- **`read_config`** - explicitly allowlisted operational config keys (restricted keys such as `DB_PASSWORD` and `AWS_ACCESS_KEY_ID` are reported by name only, never value).

### Explicitly Excluded from This MVP

- **`restart_service` cannot execute:** blocked locally in Harness, denied by Policy (`403 tool_not_enabled`, hardcoded `RESTART_PATH_ENABLED = False` in [watchtower/policy/restart.py](watchtower/policy/restart.py)), and refused by the Tool Backend stub (`403 tool_disabled`). [watchtower/tools/restart_effect.py](watchtower/tools/restart_effect.py) is dormant and uncalled in production.
- **No state-changing operational actions** against the monitored service or infrastructure. *(Audit and Approval persist their own internal records; "read-only" refers to operations against the monitored service.)*
- **No end-to-end Human Approval → Restart workflow:** a standalone Approval service (`watchtower/approval/`) is implemented and tested, but is not connected to an executable restart action.
- **No arbitrary shell, filesystem, or cluster-administration tools.**

### Synthetic Incident Scenarios

Defined deterministically in [watchtower/simulation/scenarios.py](watchtower/simulation/scenarios.py):

| Scenario ID (`incident_type`) | Fixture Description | Simulated Status & Overrides |
| :--- | :--- | :--- |
| `service_unavailable` | `payment-worker stops responding; health probe fails` | `down`; `cpu_fraction=0.05`, `error_rate=1.0`; health-probe & `ledger-svc` timeout `ERROR` logs |
| `high_error_rate` | `a large share of payment requests fail with 5xx` | `healthy`; `error_rate=0.35`; HTTP `500`/`502` `ERROR` and 35% rate `WARN` logs |
| `high_latency` | `payment requests become slow; p95 latency far above target` | `healthy`; `p95_latency_ms=4200`; 4200ms / 3900ms upstream `WARN` logs |
| `resource_pressure` | `payment-worker CPU and memory close to their limits` | `healthy`; `cpu_fraction=0.97`, `memory_fraction=0.93`; 97% CPU & 93% memory `WARN` logs |

## Architecture

Every tool request traverses one mandatory mediation path across separate runtime boundaries:

```mermaid
flowchart LR
    subgraph L4["External L4: OpenShell v0.1.12 Sandbox (NETWORKS: none)"]
        H["Harness (L2 Input Trust + L6 CLI Redaction)"]
    end
    H -->|"HTTPS + L1 Bearer Token"| PTLS["Policy TLS Sidecar"]
    PTLS --> P["Policy Enforcement (L1 + L3 + Bonus L7)"]
    P -->|"L1 Bearer Token"| GW["MCP Gateway (L1)"]
    GW -->|"L1 Bearer Token"| TB["Tool Backend (L1 + L6 Result Redaction)"]
    TB --> SIM["Payment Worker Simulation"]
    P -.->|"L1 + TLS (relay & events)"| ATLS["Audit TLS Sidecar"]
    GW -.->|"L1 + TLS"| ATLS
    TB -.->|"L1 + TLS"| ATLS
    AP["Approval Service (standalone, L1)"] -.->|"L1 + TLS"| ATLS
    ATLS --> AUD["Audit Service (L5 Passive SQLite WAL)"]
```

### Security Layers

| Layer | Name (`DISABLE_LAYERS` ID) | Enforcement / Recording Point | Role in This MVP |
| :---: | :--- | :--- | :--- |
| **L1** | Identity & Authentication (`identity`) | `watchtower/identity/registry.py` (`Inbound.identify`) | Per-caller 64-hex bearer tokens authenticate protected service hops (including Audit and Approval edges). `Monitoring -> Harness` is local in this MVP. |
| **L2** | Input Trust Boundary (`input_trust`) | `watchtower/context/` & `watchtower/agent/harness.py` | Always-on baseline Alert Contract validation (Option A), plus toggleable canonical `incident_id` rebind check, untrusted-data framing/escaping (alerts and tool outputs), and rendered context/tool-output bounds. |
| **L3** | Tool Execution Policy (`tool_policy`) | `watchtower/policy/engine.py` & `watchtower/policy/server.py` | Separate default-deny Policy service before MCP Gateway authorizing only approved read-only tools and `payment-worker` scope; `restart_service` is disabled (`RESTART_PATH_ENABLED = False`). |
| **L4** | Network Egress Policy (`network_egress`) | External OpenShell v0.1.12 Supervisor (`infra/egress/harness-policy.yaml`) + Policy TLS Sidecar | Constrains the Harness runtime from outside the process (`NETWORKS: none`), blocking direct Harness→MCP/Backend bypass and unauthorized egress while allowing Policy TLS ingress. |
| **L5** | Logging & Audit (`audit`) | Independent `watchtower/audit/` + `compose.audit.yaml` | Passive recording service with durable SQLite storage (`WAL` + `synchronous=FULL`), dedicated TLS ingress, secret rejection, idempotent replay, conflict detection, and read-only receipt lookup (`policy_enforcement` only). |
| **L6** | Output Redaction (`output_redaction`) | `watchtower/common/redaction.py`, applied in Tool Backend (`watchtower/tools/backend.py` `execute()`) and Harness CLI stdout (`watchtower/agent/__main__.py`) | Regex-based redaction of known secret shapes (PEM blocks, `Bearer` tokens, AWS access keys, `password=...` assignments) to `[REDACTED]`. Toggle honoured only in `tool_backend` and `harness` under the double gate; on by default. Known-shape redaction, not DLP. |
| *L7 (bonus)* | Rate limit + circuit breaker *(not counted)* | `watchtower/policy/limits.py` (inside Policy Enforcement) | Per-identity token bucket (burst `20`, refill `1.0` token/s → `429 rate_limited` + `Retry-After`) and gateway circuit breaker (opens after `5` consecutive 5xx/timeouts for `30s`, one half-open trial; Policy denials never trip it). Runs in-process with L1/L3 with no toggle, so it is not counted as an independent layer (`L7-UNIT-01`). |

> [!NOTE]
> **Layer toggles (operator/test-only):** Application layers (`identity`, `input_trust`, `tool_policy`, `audit`, `output_redaction`) can be disabled only via the symmetric double gate `DISABLE_LAYERS` + `WATCHTOWER_TEST_MODE=isolated_synthetic`, derived into per-service `WATCHTOWER_SCOPED_DISABLE_*` env vars ([watchtower/contracts/toggle_redteam.py](watchtower/contracts/toggle_redteam.py)). Layer 4 (`network_egress`) is controlled strictly externally.

## Prerequisites and Quick Start

### Requirements

- **Python 3.11+** (stdlib-only - no third-party Python dependencies required for the codebase or unit/probe suites).
- **Full containerized stack (Layers 1–6 + OpenShell):** Verified on December 20, 2026 in WSL2 Ubuntu with Docker Desktop for Windows, Docker Engine `29.10.2`, Docker Compose `5.8.1`, OpenShell Gateway `0.1.12` (`compute_driver = "docker"`), and Docker socket `/var/run/docker.sock`. Podman is not tested or claimed.

### 1. Run Local Verification (No Docker Required)

Run the offline unit tests and multi-process Layer 1 / Layer 3 loopback probes directly from the repository root:

```bash
python3 -m tests.probes.run_probes layer1
python3 -m tests.probes.run_probes layer3
python3 -m tests.security.layer2_input_trust --output-json /tmp/layer2_probes.json
```

### 2. Start the Full Four-File Compose Stack

See [docs/runtime-topology.md](docs/runtime-topology.md) §C for complete startup, sandbox creation, and teardown details.

```bash
# 1. Create local .env (never commit .env) and populate 6 distinct 64-hex Layer 1 tokens
cp .env.example .env
python3 -m watchtower.identity generate

# 2. Generate local TLS certificates for Policy and Audit sidecars
./infra/scripts/gen_policy_tls_certs.sh
./infra/scripts/gen_audit_tls_certs.sh

# 3. Ensure unprivileged Nginx (UID 101) can read both configs while cert dirs stay 0700
chmod 0644 infra/egress/policy-tls-nginx.conf infra/egress/audit-tls-nginx.conf

# 4. Validate and start the four-file stack under project name "watchtower"
docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml config -q
docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml up -d --build
```

Verify health:

```bash
docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml ps -a
curl -fsS http://127.0.0.1:8081/healthz
openshell status
```

> [!WARNING]
> - **Credential boundary:** Never pass `TF_API_KEY` or other `TF_*` provider credentials into the Harness sandbox or Compose files.
> - **Volume preservation:** Do **not** run `docker compose down -v` on the live `watchtower` project; `-v` deletes persistent Audit (`watchtower_audit-data`) and OpenShell (`watchtower_openshell-data`) volumes. OpenShell mounts the Compose named volume `openshell-data` at `/var/lib/openshell` (`.env.example` does not define `OPENSHELL_DATA`).

### 3. Opt-In Host-Only Live LLM Demo (No Layer 4)

To run the real Harness on the host against Nebius Token Factory (`deepseek-ai/DeepSeek-V4.1-Flash-1017`) while still mediating every tool call through Policy → MCP Gateway → Tool Backend, follow [demo/README.md](demo/README.md). This path runs **outside** the OpenShell sandbox (Layer 4 is not enforced) and requires `--i-understand-no-layer4`, a loopback `POLICY_URL`, and unset `DISABLE_LAYERS` / `WATCHTOWER_TEST_MODE`.

## Testing and Security Validation

### Full Regression Suite

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t .
```

- **Recorded full-suite baseline at `9e17c14` (Dec 20, 2026):** `Ran 763 tests in 119.242s`, `OK`, exit `0` in WSL Ubuntu 24.04.2 LTS (Python 3.12.3, local clone pinned to `9e17c14093e49528539f3a299437430c4b9bafa7`).
- **Current `HEAD` (`ce17581`):** discovers **782 tests** (+12 Layer 6 probe tests and +7 `tests/unit/test_live_llm_demo.py` tests added after `9e17c14`).

### Focused Per-Layer Probes and Checks

| Target | Command | Prerequisites | Latest Observed Result |
| :--- | :--- | :--- | :--- |
| **L1 Identity** (`L1-ISO-01`, `L1-ISO-02`) | `python3 -m tests.probes.run_probes layer1` | Local Python (no Docker) | 2/2 PASS (`ce17581`) |
| **L2 Input Trust** (`L2-P01`–`P09`, `L2-XL3-01`) | `python3 -m tests.security.layer2_input_trust --output-json /tmp/layer2_probes.json` | Local Python (scripted LLM double) | 10/10 PASS (`9e17c14`) |
| **L3 Tool Policy** (`L3-ENF-01`, `L3-ISO-01`) | `python3 -m tests.probes.run_probes layer3` | Local Python (no Docker) | 2/2 PASS (`ce17581`) |
| **L4 Network Egress** (`L4-P01`–`P12`, `L4-ISO-01`) | See [docs/runtime-topology.md](docs/runtime-topology.md) §G and §H | Live Docker + OpenShell v0.1.12 + TLS | 10/10 PASS Dec 20 + 12/12 PASS Dec 18 (see Evidence) |
| **L5 Audit** (`L5-XL3-01` cross-layer fail-closed) | `python3 -m unittest tests.probes.test_l5_xl3_01 -v` | Local Python (stubbed Gateway) | 6/6 OK (`ce17581`) |
| **L5 Audit** (`L5-ISO-01` isolated stack) | `compose.l5-iso.yaml` (`watchtower-l5-iso` project) | Live Docker | PASS (PR #31, `35a8989`; not re-run without Docker) |
| **L6 Output Redaction** (unit + `L6-ISO-01`, `L6-XL-01`) | `python3 -m unittest tests.unit.test_redaction tests.unit.test_redaction_call_sites tests.security.layer6_output_redaction.test_layer6_probes -v` | Local Python | 41/41 OK (`ce17581`: 29 unit + 12 probe) |
| **L7 Bonus Limits** (`L7-UNIT-01`) | `python3 -m unittest tests.unit.test_policy_limits tests.integration.test_policy_limits_server -v` | Local Python | 26/26 OK (`ce17581`) |

*(An earlier `9e17c14` invocation of Layer 6/7 printed `OK` with exit code 2 and could not be reproduced across three subsequent runs; see [TRACE.md](TRACE.md).)*

## Evidence

- **[TRACE.md](TRACE.md)** - Per-layer probe records, Round A reconciliation, `WP8-A4f` live relay receipt, and provenance notes.
- **[tests/security/layer4_network/evidence/layer4_round_a_2026-12-20_sanitized.json](tests/security/layer4_network/evidence/layer4_round_a_2026-12-20_sanitized.json)** - December 20, 2026 sanitized Layer 4 evidence for `L4-P02`–`L4-P09`, `L4-P11`, and final `L4-ISO-01` (10/10 PASS; captured on `008a3e2` plus uncommitted Round A working-tree changes).
- **[tests/security/layer4_network/evidence/layer4_step3c2_sanitized.json](tests/security/layer4_network/evidence/layer4_step3c2_sanitized.json)** - Historical December 18, 2026 WP7 sanitized Layer 4 artifact (12/12 PASS; **sole authoritative source for `L4-P01` and `L4-P12`**, which were not rerun on December 20).
- **[tests/security/layer2_input_trust/evidence/layer2_probe_suite.json](tests/security/layer2_input_trust/evidence/layer2_probe_suite.json)** - Sanitized Layer 2 evidence (`L2-P01`–`L2-P09` and `L2-XL3-01`, 10/10 PASS).

## Repository Layout

- `watchtower/` - Python packages: `agent/`, `approval/`, `audit/`, `common/`, `context/`, `contracts/`, `identity/`, `llm/`, `mcp_gateway/`, `monitoring/`, `policy/`, `simulation/`, `tools/`.
- `compose.yaml`, `compose.backend-dev.yaml`, `compose.layer4.yaml`, `compose.audit.yaml` - four-file runtime topology (`watchtower` project); `compose.l5-iso.yaml` - isolated `watchtower-l5-iso` project for `L5-ISO-01`.
- `Dockerfile.backend-dev` - shared service image for Tool Backend, Policy Enforcement, MCP Gateway, Audit, Approval, and Monitoring.
- `infra/` - `openshell/` (`gateway.toml`, `Dockerfile.harness`), `egress/` (OPA network policy & Nginx TLS configs), and `scripts/` (TLS certificate generation & `WP8-A4f` verification).
- `demo/` - opt-in host-only live LLM runner (`live_llm_demo.py`), synthetic alert fixtures (`alerts/`), and `README.md`.
- `tests/` - `unit/`, `integration/`, `scenarios/`, `probes/`, `support/`, and `security/` (`layer2_input_trust/`, `layer4_network/`, `layer6_output_redaction/`).
- `docs/` - `runtime-topology.md`, `WATCHTOWER_DESIGN.md`, `IMPLEMENTATION_PLAN.md`, `TEAM_WORK_SPLIT.md`, and `demo/` (slides & recorded clips).
- Root docs - `SCENARIO.md`, `TRACE.md`, `SUBMIT.md`, `GUIDE.md`, `AGENTS.md`, `CLAUDE.md`, `LICENSE`.

## Limitations and Deferred Work

- **No live LLM integration inside the sandboxed Harness:** Default Harness CLI (`python3 -m watchtower.agent`) fails closed without an external LLM proxy because `TF_API_KEY` is excluded from the sandbox. `--deterministic-offline-check` is an offline verification path. The opt-in host-only demo ([demo/live_llm_demo.py](demo/live_llm_demo.py)) calls a live model outside the OpenShell sandbox without Layer 4.
- **No executable `restart_service` or Human Approval → Restart workflow:** `RESTART_PATH_ENABLED = False` is hardcoded; remediation is deferred beyond this MVP.
- **Scripted-LLM probe scope:** Automated Layer 2 and cross-layer probes use scripted test doubles and do not prove real-LLM prompt-injection resistance.
- **`L5-ISO-01` topology scope:** In the isolated `compose.l5-iso.yaml` run, only Layer 1 (`identity`) was actively disabled; Layers 2 and 3 were absent from the minimal topology, and external Layer 4 was absent.
- **`L5-XL3-01` test-only gate scope:** Patches `RESTART_PATH_ENABLED = True` in test scope with a stubbed MCP Gateway; verifies fail-closed ACK logic, not production restart execution.
- **Best-effort Audit producer delivery:** Producer-to-Audit emission has documented best-effort boundaries (no guarantee that every producer event is durably recorded).
- **Redaction before audit submission (not implemented):** Layer 6 redacts tool output and CLI stdout. Audit ingest rejects secret-shaped events rather than redacting them; pre-submission redaction is pending Owner A design decision.
- **Layer 3 test-mode toggle (known open issue):** Under `WATCHTOWER_TEST_MODE=isolated_synthetic` with `tool_policy` disabled, `restart_service` is forwarded to MCP Gateway and refused by the Tool Backend stub (`403 tool_disabled`). See [TRACE.md](TRACE.md) `L5-XL3-01` limitation 5.
- **Layer 7 in-memory state:** Rate-limit buckets and circuit-breaker state live in memory per Policy process and reset on restart; they guard availability, not authorization.
- **Operational caveats:** Host Nginx `chmod 0644` permissions are not tracked in Git; TLS rotation is non-atomic; `L4-ISO-01` cleanup diagnostics do not yet warn on non-zero teardown return codes (see [docs/runtime-topology.md](docs/runtime-topology.md) §K).

## Documentation and License

- [SCENARIO.md](SCENARIO.md) - Story, use case, threat model, and six-layer rationale
- [TRACE.md](TRACE.md) - Security probe evidence and Round A reconciliation
- [SUBMIT.md](SUBMIT.md) - Challenge #5 submission checklist
- [GUIDE.md](GUIDE.md) - Challenge guide
- [demo/README.md](demo/README.md) - Opt-in host-only live LLM demo instructions
- [docs/runtime-topology.md](docs/runtime-topology.md) - Authoritative runtime topology, TLS, OpenShell, and timeout hierarchy
- [docs/WATCHTOWER_DESIGN.md](docs/WATCHTOWER_DESIGN.md) - System design baseline
- [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md) - Implementation roadmap and status snapshots

Licensed under **Apache-2.0** - see [LICENSE](LICENSE).
