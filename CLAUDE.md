<<<<<<< HEAD
# Claude Code project instructions

The canonical shared project instructions are in [`AGENTS.md`](AGENTS.md).

@AGENTS.md
=======
# Watchtower — Challenge #5 "Seven Layers Deep"

Read this before doing anything in this repo. It's project context for any
Claude session (or human) picking this up fresh.

## What this is

Hackathon team repo for BIU 2026 Agentic AI Security Hackathon, Challenge #5
(hardest track: build defense-in-depth layers around a deliberately insecure
agent). Deadline: **22 Dec 2026, 23:59**. Submission repo must end up public
under `agentic-ai-security-biu-2026` as `ch5-<team-slug>`, tagged
`submission-v1`.

Scenario: **Watchtower**, an AI incident-response/triage agent for fictional
Orbita Cloud, investigating one simulated service, `payment-worker`.

**Read these in order before writing code:**
1. `docs/WATCHTOWER_DESIGN.md` — the agreed system design, 5-layer security
   architecture, threat model, tool contracts.
2. `docs/IMPLEMENTATION_PLAN.md` — phased build order, contract freeze waves,
   repo layout, acceptance checklist.
3. `docs/TEAM_WORK_SPLIT.md` — who owns what (Owner A / Owner B), branch
   rules, PR process, file ownership table.
4. `SCENARIO.md`, `TRACE.md` — the challenge's own required deliverables
   (currently reflect an EARLIER 7-layer/6-attack framing from before the
   design docs existed — see "Known inconsistency" below).
5. `GUIDE.md`, `README.md` (repo root) — the official challenge rules,
   grading, independence requirements. These are the ground truth for
   what's actually scored; the docs/ files are our own planning on top of
   them.

## Who you're working with

This repo has **two contributors with their own agent sessions working in
parallel**, per `docs/TEAM_WORK_SPLIT.md`:

- **Owner A** — Harness/agent loop, LLM Adapter, Context Builder, Layer 2
  (Input Trust), Layer 4 (Network Egress), Layer 5 (Audit Service), shared
  Compose topology (`compose.yaml`, `compose.layer4.yaml`, `infra/`).
- **Owner B** — Payment Worker Simulation, Monitoring, Scenario Controller,
  Tool Backend (all 4 tools), MCP Gateway integration, Policy Enforcement
  (Layer 3), Human Approval, Layer 1 (Identity), the backend-dev Compose
  override (`compose.backend-dev.yaml`).

**Never edit the other owner's files without them asking for it.** The exact
split is in `docs/TEAM_WORK_SPLIT.md` §5 (file/directory ownership table).
If you're not sure whose file something is, ask before touching it.

## Current actual state of the repo (as of this file's commit)

- `agent/`, `demo-data/` — a **throwaway, deliberately undefended baseline
  agent** built BEFORE the design docs existed, under the original
  7-layer/6-attack framing. It's a single flat script
  (`agent/watchtower.py`) with no Harness/Policy/Gateway separation — it
  does NOT match the architecture in `docs/WATCHTOWER_DESIGN.md`. It's kept
  because it's real, verified evidence that the 5 required attacks succeed
  against an undefended stack (see `agent/README.md` and `TRACE.md` for
  what was actually run and confirmed). **Do not build new work on top of
  this script** — build the new owner-specific modules under `watchtower/`
  per the layout in `docs/IMPLEMENTATION_PLAN.md` §3 instead.
- `SCENARIO.md`, `TRACE.md` — filled in under the OLD framing (7 layers, 6
  attacks). **Known inconsistency:** these need to be rewritten to match
  the NEW 5-layer design once the new architecture starts landing. Don't
  trust their layer names as current truth; `docs/WATCHTOWER_DESIGN.md` §8
  is the current layer list (Identity, Input Trust, Tool Policy, Network
  Egress, Audit — 5 layers, not 7).
- `docs/` — the 3 planning docs above, current and authoritative for
  architecture decisions.
- No `watchtower/` directory exists yet — that's the real build, not
  started.

## Environment notes

- **Docker, not Podman**, is the local runtime (the official guide
  default-suggests Podman; we're intentionally using Docker instead — see
  `docs/IMPLEMENTATION_PLAN.md` principle #11: document infra deviations,
  don't switch tech just to match the guide).
- The shared lab infra (`OpenShell` gateway + MCP gateway stub) lives in a
  **sibling repo**, `agentic-ai-security-biu-2026/lab`, cloned next to this
  one (`../lab`). `compose.yaml` assumes that relative path. Clone it if
  it's not already there:
  ```bash
  cd .. && git clone https://github.com/agentic-ai-security-biu-2026/lab.git
  ```
- For quick local dev without Docker at all, the MCP gateway stub
  (`../lab/mcp-gateway-stub/gateway.py`) is pure-stdlib Python and can be
  run as a bare process — see `agent/README.md` for the exact commands.
  Full OpenShell sandbox testing needs the real `docker compose up
  -d --build` from the repo root, which needs normal internet access to
  pull `quay.io/ai-openshell/gateway`.
- Real `.env` (with the Nebius Token Factory key, real `GATEWAY_TOKEN`,
  etc.) is gitignored — never commit it. `.env.example` is the template.

## Git rules (from `docs/TEAM_WORK_SPLIT.md` §6)

1. Never commit directly to `main`.
2. One feature branch per component, e.g. `feat/payment-worker-simulation`,
   `feat/policy-enforcement`, `feat/harness-investigation`.
3. Keep PRs focused on one component or contract.
4. PR description should cover: purpose/scope, files changed, contract
   changes (if any), tests run, security implications, known limitations.
5. Rebase/merge frequently — don't let a branch drift for days.
6. Never commit `.env`, tokens, API keys, or real secrets. (Planted fake
   secrets in `demo-data/` are fine — they're clearly marked synthetic.)

## Language / stack

Python, stdlib-first. `pydantic` (or dataclasses) for the Alert/Tool/Policy/
Audit contract schemas in `docs/IMPLEMENTATION_PLAN.md` §5. No C++, no heavy
frameworks — nothing here is performance-bound; the constraint is time, not
compute.

## Current task in flight

Owner B is starting **WP1** (per `docs/TEAM_WORK_SPLIT.md` §3): thin Payment
Worker Simulation + one deterministic scenario + Monitoring emitting a
structured alert, on branch `feat/payment-worker-simulation`. Build under
`watchtower/simulation/`, `watchtower/monitoring/`, per the layout in
`docs/IMPLEMENTATION_PLAN.md` §3. Use the Alert Contract fields from
`docs/IMPLEMENTATION_PLAN.md` §5.1 exactly.
>>>>>>> da9b97486f38e2ee710edfd8ed134c338ecc8bee
