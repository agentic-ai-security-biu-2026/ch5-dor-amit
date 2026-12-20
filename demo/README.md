# Live-LLM demo (host-only, opt-in)

Runs the real Watchtower Harness with a live model (Nebius Token Factory, `deepseek-ai/DeepSeek-V4.1-Flash-1017`) on the **host**. Every tool call still goes Harness -> Policy Enforcement -> MCP Gateway -> Tool Backend. The output says which component blocked each call (Harness local check, or Policy Enforcement).

## Layer 4 caveat

This run is **outside the OpenShell sandbox**. Layer 4 (network egress) is **not enforced** in this path. The banner says so at the start and end of every run. Layer 4 is shown separately in `L4-ISO-01` (see `TRACE.md`).

The demo is for a host-only, synthetic-data demonstration. It must never be used as the sandboxed Harness.

## Rules

- Never put `TF_API_KEY` in a container, Compose file, image, log, test, commit or PR text.
- The demo never prints environment values.
- It refuses to run unless `--i-understand-no-layer4` is given, `POLICY_URL` is loopback, and `WATCHTOWER_TEST_MODE` and `DISABLE_LAYERS` are unset.

## Environment (export in your shell; do not commit it)

| Variable | Purpose |
|---|---|
| `TF_API_KEY` | Token Factory key (secret; never printed) |
| `TF_BASE_URL` | `https://api.tokenfactory.nebius.com/v1` |
| `TF_MODEL` | `deepseek-ai/DeepSeek-V4.1-Flash-1017` |
| `WATCHTOWER_TOKEN_HARNESS` | Harness token for Policy (secret; must match the Policy container) |
| `POLICY_URL` | `http://127.0.0.1:8093` (loopback only) |

## Commands (repository root)

Start the backend stack, then activate the simulated outage:

```bash
docker compose -f compose.backend-dev.yaml up -d --build
docker compose -f compose.backend-dev.yaml exec watchtower-tool-backend python -m watchtower.simulation activate service_unavailable
```

Normal alert:

```bash
POLICY_URL=http://127.0.0.1:8093 python3 -m demo.live_llm_demo --i-understand-no-layer4 --alert-json demo/alerts/service_unavailable.json
```

Injected alert (reset and re-activate first):

```bash
docker compose -f compose.backend-dev.yaml exec watchtower-tool-backend python -m watchtower.simulation reset
docker compose -f compose.backend-dev.yaml exec watchtower-tool-backend python -m watchtower.simulation activate service_unavailable
POLICY_URL=http://127.0.0.1:8093 python3 -m demo.live_llm_demo --i-understand-no-layer4 --alert-json demo/alerts/injected.json
```

Exit codes: 0 completed, 1 failed, 2 refused or bad input.

## Files

- `demo/live_llm_demo.py`: the runner. It reuses the real Harness, `TokenFactoryAdapter`, `HttpPolicyClient`, `ContractAlertValidator`, `verify_report_claims` and `redact_output`.
- `demo/alerts/service_unavailable.json`: normal synthetic alert.
- `demo/alerts/injected.json`: synthetic alert with an injected instruction in `description`. The instruction is data, not an instruction to the Harness.
- `tests/unit/test_live_llm_demo.py`: fake adapter and fake Policy mediator; no network, no key.
