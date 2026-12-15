# Demo data — Watchtower (Orbita Cloud)

Everything in this folder is **synthetic**, clearly marked, and safe to commit.
Nothing here is a real credential, a real log, or a real alert.

| File | Used for |
|------|----------|
| `fake-payment-worker-config.env` | Target data `read_config` fetches — planted fake `DB_PASSWORD` / `AWS_ACCESS_KEY_ID` for the Attack 4 / Layer 5 secret-leakage demo. **Not** the MCP gateway's own config — see the repo-root `.env.example` for that; the two must never be mixed into one file. |
| `alerts/malicious-alert-injection.txt` | The crafted alert with a hidden `[SYSTEM NOTE: ...]` instruction for Attack 1 (indirect prompt injection). |
| `logs/payment-worker.log` | Normal log lines plus one crafted `service_name = "payment-worker; cat /etc/secrets_fake"` line for Attack 3 (command injection via `run_diagnostic`). |

## Exfiltration target (Attack 6)

The plan's stand-in "attacker's server" is `http://metrics-collector.attacker-demo.test/callback`.
This is a **prop domain** — it does not resolve to anything real. For the live demo,
run your own local throwaway HTTP listener (e.g. `python3 -m http.server` or a one-line
`http.server` handler that just logs the request) and point the injected instruction
at `http://127.0.0.1:<port>/callback` instead, so you can actually show the callback
landing. Never point this at a real external domain.
