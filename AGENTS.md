# Watchtower — Shared Agent Instructions

These rules apply to all contributors and coding agents, including Antigravity CLI and Claude Code. The project documents in `docs/` are the source of truth for detailed design and implementation decisions.

## Read before changing code

For any non-trivial task, read the relevant sections of:
- `docs/WATCHTOWER_DESIGN.md` — product scope, architecture, threats, security layers and expected behavior.
- `docs/IMPLEMENTATION_PLAN.md` — phases, contracts, dependencies, testing and acceptance criteria.
- `docs/TEAM_WORK_SPLIT.md` — Owner A/B responsibilities, contract ownership and collaboration rules.

Also inspect the relevant code, tests, Compose files and `git status`. Do not create duplicate copies of these documents in the repository root. If an expected path differs, inspect the repository and report it rather than creating a duplicate.

If approved documents, contracts or recorded team decisions conflict, stop and report the conflict; do not silently choose one. Treat proposals and TODOs as unimplemented until verified.

## Project scope

- Watchtower investigates synthetic incidents affecting only the fictional Orbita Cloud `payment-worker` service.
- Do not connect to real payment systems, customer data or shared workshop infrastructure.
- Do not add arbitrary shell execution, filesystem access, tools, network destinations or unrelated service-management features.
- The approved tool set is `query_logs`, `run_diagnostic`, `read_config` and `restart_service`. Do not expand it or its schemas without joint approval.
- Keep `restart_service` unavailable/denied until Wave 2 contracts and every Layer 3/approval/Audit prerequisite are implemented and verified.

## Security and architecture invariants

- Preserve separate runtime security boundaries for Harness, Policy Enforcement, MCP Gateway and Audit Service. Tool Backend and Payment Worker Simulation may be co-located only if no required boundary is weakened.
- The only tool path is `Harness -> Policy Enforcement -> MCP Gateway -> Tool Backend -> Payment Worker Simulation`. Never add a direct Harness-to-MCP or Harness-to-Backend path.
- An LLM tool call is an untrusted request, not authorization. Policy Enforcement independently validates identity, tool, arguments, service scope and policy preconditions.
- Treat alerts, logs, tool outputs and external operational text as untrusted data. Keep them separate from trusted system instructions.
- Validate input at the Harness ingress boundary. Bind the canonical internal `incident_id` to trusted Harness state; never accept a later replacement from external data or the LLM.
- Keep the six security layers independent: (1) Identity, (2) Input Trust, (3) Tool Execution Policy, (4) Network Egress, (5) Logging & Audit, (6) Output Redaction. Do not double-count one enforcement point as multiple layers. Layer 6 (`output_redaction`) was approved as a sixth layer by Owner A (Asaf) on 2026-12-21; its enforcement points are the Tool Backend result path and the Harness CLI stdout, separate from Policy, Gateway and Audit.
- Layer 4 must constrain the actual Harness runtime from outside the Harness process. Docker network segmentation alone is not proof of independent egress enforcement.
- `DISABLE_LAYERS` is operator/test-runner-only and limited to isolated synthetic-data tests. Layer 4 must be disabled externally at its real enforcement point; Harness must never control its own network boundary.
- Audit is passive and independently deployed. It returns a durable ACK only after protected storage confirms persistence. Layer 3—not Audit—fails closed for restart when the required ACK is missing or unverifiable.
- Never automatically retry a restart with an unknown outcome. Verify read-only where possible and report uncertainty.

## Contracts and ownership

- Freeze only the cross-owner Wave 1 contracts before the thin baseline: Alert, Tool, basic read-only Policy, and `DISABLE_LAYERS` semantics.
- Freeze Wave 2 before dependent security integration or enabling restart: Identity/Credential, Approval, Audit Event/durable ACK, and sensitive-action Policy semantics.
- Owner-managed internal interfaces do not block Wave 1; their owner must provide a documented interface and mock/fixture before another owner depends on it.
- Owner A owns `watchtower/agent/`, `watchtower/llm/`, `watchtower/context/`, `watchtower/audit/`, Layer 4, shared Compose/runtime topology and `TRACE.md` coordination.
- Owner B owns `watchtower/simulation/`, `watchtower/monitoring/`, `watchtower/tools/`, `watchtower/mcp_gateway/`, `watchtower/policy/`, `watchtower/approval/` and service-side Layer 1 identity.
- Respect `docs/TEAM_WORK_SPLIT.md` for exact ownership. Do not edit another owner's files or shared contracts without prior coordination. Each layer owner supplies and runs that layer's probe; A coordinates evidence collection.

## Development workflow

1. Inspect the current implementation, relevant docs/contracts, tests and working-tree changes.
2. Before a non-trivial change, state the goal, non-goals, files to change, dependencies and verification plan.
3. Implement the smallest coherent change. Avoid broad refactors, speculative abstractions and unnecessary dependencies/frameworks.
4. Add/update tests, run focused checks, inspect the final diff and run `git diff --check`.
5. Report changed files, commands actually run, observed results, limitations and outstanding dependencies. Never claim an unrun test passed.

Use the language, framework, runtime and package manager agreed by both contributors and recorded in the project docs. Follow existing repository conventions; do not silently introduce a second language/runtime or a new Agent Framework.

## Parallel work, Git and safety

- A and B work on separate feature branches and preferably separate clones or Git worktrees. Do not run two coding agents against the same writable working tree.
- Keep PRs small and focused. Do not commit directly to `main`. Coordinate changes to shared contracts, root docs and Compose files; one editor at a time.
- Never overwrite or revert pre-existing user changes. Do not commit, push, merge, publish, tag, delete branches or reset environments unless explicitly requested.
- Ask before destructive or externally visible actions, including deleting data/volumes, changing firewall rules, disabling real controls or altering credentials.
- Never print or commit secrets, `.env` files, tokens, keys, certificates or sensitive generated state.

## Tests and evidence

- Test negative and boundary cases, not just happy paths: malformed/missing/unknown fields, invalid types and lengths, wrong service, unknown tools, spoofed/rebound incident IDs and prompt-injection content.
- Layer 2 evidence must demonstrate its own deterministic ingress validation/framing; a rejection by Layer 3 does not prove Layer 2.
- Layer 4 evidence must come from the actual Harness runtime: block direct Harness-to-MCP bypass while preserving the authorized Policy-to-MCP route.
- Layer 5 is detective: with preventive layers disabled in an isolated test, a safe probe must be durably recorded with actor, action, decision/result, time and incident context.
- Record exact commands/configuration, disabled-layer set, enforcement point, expected and observed result, and evidence location in `TRACE.md` as tests are completed.

Detailed release requirements belong in `docs/IMPLEMENTATION_PLAN.md` and `SUBMIT.md`; keep documentation and security claims consistent with observed implementation and test evidence.
