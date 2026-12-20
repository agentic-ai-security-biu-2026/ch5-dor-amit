# Submit — Challenge#5

Full process: [hub submission guide](https://github.com/agentic-ai-security-biu-2026/hackathon-hub/blob/main/docs/submission.md).

## Repo

- [ ] Published under [`agentic-ai-security-biu-2026`](https://github.com/agentic-ai-security-biu-2026) as **`ch5-<team-slug>`**
- [ ] Was private during build is fine; **public** by **22 Dec 2026, 23:59**
- [ ] Tag **`submission-v1`** on the default branch
- [ ] Apache-2.0 `LICENSE`; no secrets; no shared-cluster break attempts

## README

- [ ] Team name + member names (and GitHub usernames)
- [ ] Challenge#5 — Seven Layers Deep
- [ ] **Demo link** (slides **or** ≤5–7 min recording) — reachable without asking you
- [ ] How to run / pointer to `GUIDE.md`

## Challenge artifacts

- [x] ≥5 independent layers with probe evidence *(TRACE summary table; L1, L3 and L5 records have no tracked evidence file, L2 and L4 do)*
- [x] `SCENARIO.md` + `TRACE.md` (or `REDTEAM.md`)
- [x] Feature flags / toggles to disable layers for demos *(operator/test-only double gate, `WATCHTOWER_TEST_MODE=isolated_synthetic`)*
- [ ] Demo: disable one layer live (or on recording); another still blocks
