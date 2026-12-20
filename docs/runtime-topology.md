# Watchtower — Runtime Topology & Layer 4 Operations Guide

**Status:** Verified Layer 4 (WP7) operational baseline (`feat/wp7-openshell-spike`)  
**Owner:** Owner A (`infra/`, `compose.yaml`, `compose.layer4.yaml`, Layer 4) — integrates unmodified Owner B backend services (`compose.backend-dev.yaml`)  
**Scope:** Synthetic Orbita Cloud `payment-worker` incident triage (read-only Wave 1 tool path; `restart_service` remains disabled until Wave 2 Approval & Layer 5 Audit ACK).

---

## A. Architecture Overview

The finalized Watchtower Layer 4 runtime enforces a single mandatory mediation path for all tool execution:

```text
Harness (OpenShell sandbox, NETWORKS: none)
  └──► OpenShell Supervisor (Layer 4 external network egress enforcement, OPA)
         └──► TLS Sidecar (watchtower-policy-tls, unprivileged Nginx :8443, TLS 1.2/1.3)
                └──► Policy Enforcement (watchtower-policy :8093, Layer 3)
                       └──► MCP Gateway (watchtower-mcp-gateway :8091)
                              └──► Tool Backend + Payment Worker Simulation (watchtower-tool-backend :8092)
```

### Component Responsibilities and Trust Boundaries

- **Harness application controls (Layer 2 — Input Trust & Budgets):** Validates incoming alerts against `alert_contract.md`, binds an immutable canonical internal `incident_id`, frames untrusted operational data separately from system instructions, enforces iteration/tool-call/retry/timeout budgets, and blocks `restart_service` locally before Policy mediation.
- **Layer 4 — OpenShell Network Egress Enforcement (`infra/egress/harness-policy.yaml`):** Enforced **outside** the Harness process by OpenShell Supervisor (OPA). Restricts outbound traffic solely to `/usr/local/bin/python3.13` connecting to `172.28.10.10:8443/32`. OpenShell's process-identity match and network allowlist together constitute **one** security layer (Layer 4) — they are not double-counted as two independent layers.
- **TLS transport authentication (Harness ↔ TLS Sidecar):** End-to-end TLS 1.2/1.3 between Python's standard trust store (extended only with Watchtower's public Root CA `policy-ca.crt`) and the unprivileged Nginx TLS Sidecar (`IP:172.28.10.10` SAN). OpenShell uses `tls: skip` so TLS is relayed end-to-end without MITM interception; an untrusted server certificate is rejected by Python before any HTTP request or bearer token is transmitted.
- **Layer 3 — Policy Enforcement (`watchtower-policy`):** Independent process validating caller identity (`harness`), closed tool allowlist (`query_logs`, `run_diagnostic`, `read_config`), argument schema, `payment-worker` scope, and strict `EXECUTED` outcome semantics.
- **MCP Gateway (`watchtower-mcp-gateway`) & Tool Backend (`watchtower-tool-backend`):** Separate processes enforcing per-hop Layer 1 bearer tokens (`policy_enforcement` → `mcp_gateway` → `tool_backend`) and reading shared synthetic `SimulationState`.

---

## B. Service, Network, and Port Inventory

### Services

| Service / Component | Runtime / Compose File | Networks & Static IPs | Host Ports | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `openshell-init` | `compose.yaml` | `network_mode: none` | None | One-shot OpenShell mTLS/JWT cert generator; exits `0`. |
| `openshell-gateway` | `compose.yaml` | `watchtower_default` | `127.0.0.1:8080`, `127.0.0.1:8081` | **Only** container with `/var/run/docker.sock` access; mounts `./infra/openshell/gateway.toml:ro`. |
| OpenShell Supervisor | OpenShell Docker driver | `host` (Docker Desktop VM netns) | None | Per-sandbox enforcement proxy spawned by `openshell-gateway`; enforces `harness-policy.yaml`. |
| Harness workload (`watchtower-harness`) | OpenShell sandbox (`watchtower-harness:layer4`) | `NETWORKS: none` | None | Runs as UID `1000:1000`; immutable `root:root` packages in `/usr/local/lib/python3.13/site-packages/watchtower`. |
| `watchtower-harness-image` | `compose.layer4.yaml` | `network_mode: none` | None | Builds `watchtower-harness:layer4` and runs offline `--help` check; exits `0`. |
| `watchtower-policy-tls-init` | `compose.layer4.yaml` | `network_mode: none` | None | One-shot leaf TLS key installer (`0440`/`0400`, UID/GID `101:101`); exits `0`. |
| `watchtower-policy-tls` | `compose.layer4.yaml` | `wt_policy_ingress` (`172.28.10.10`), `wt_policy_link` (`172.28.11.2`) | None | Unprivileged Nginx (`101:101`, `read_only: true`, `cap_drop: [ALL]`), listens on `:8443`, proxies **only** `POST /tools/call` to `172.28.11.10:8093`. |
| `watchtower-policy` | `compose.backend-dev.yaml` + `compose.layer4.yaml` | `wt_policy_link` (`172.28.11.10`), `wt_backend` (`172.28.12.10`) | None (`!reset []`) | Layer 3 Policy Enforcement on `:8093`; host port publication from `compose.backend-dev.yaml` is stripped by `compose.layer4.yaml`. |
| `watchtower-mcp-gateway` | `compose.backend-dev.yaml` + `compose.layer4.yaml` | `wt_backend` (`172.28.12.20`) | None | Authenticated MCP Gateway on `:8091`. |
| `watchtower-tool-backend` | `compose.backend-dev.yaml` + `compose.layer4.yaml` | `wt_backend` (`172.28.12.30`) | None | Tool Backend + Payment Worker Simulation on `:8092`; mounts `sim-state`. |
| `watchtower-monitoring` | `compose.backend-dev.yaml` + `compose.layer4.yaml` | `wt_backend` (`172.28.12.40`) | None | Periodic detector reading shared `sim-state` + `monitor-runtime`. |

- **Shared-lab compatibility:** Host port `8090` (used by the external Challenge #5 Echo stub) is intentionally left unallocated; the starter `../lab/mcp-gateway-stub` container was retired from `compose.yaml` because Watchtower runs its own authenticated `watchtower-mcp-gateway` (`:8091`).
- **Why Harness has `NETWORKS: none`:** OpenShell attaches zero Docker bridge interfaces to the sandbox workload container; all socket operations are intercepted and mediated through the paired OpenShell Supervisor proxy over its internal control channel.
- **Docker socket access:** Restricted strictly to the operator-controlled `openshell-gateway` container. Zero Watchtower application services and zero Harness sandboxes have Docker socket access.

### Isolated Watchtower Networks

| Network | CIDR | `internal` | Attached Services | Purpose |
| :--- | :--- | :---: | :--- | :--- |
| `wt_policy_ingress` | `172.28.10.0/24` | `true` | `watchtower-policy-tls` (`172.28.10.10`) | Dedicated HTTPS ingress target for OpenShell Supervisor; no default internet route. |
| `wt_policy_link` | `172.28.11.0/24` | `true` | `watchtower-policy-tls` (`172.28.11.2`), `watchtower-policy` (`172.28.11.10`) | Point-to-point Sidecar → Policy link; isolates Sidecar from MCP Gateway and Tool Backend. |
| `wt_backend` | `172.28.12.0/24` | `true` | `watchtower-policy` (`.10`), `watchtower-mcp-gateway` (`.20`), `watchtower-tool-backend` (`.30`), `watchtower-monitoring` (`.40`) | Internal backend mesh with Docker embedded DNS (`127.0.0.11`) and zero external NAT egress. |

---

## C. Compose Startup, Inspection, and Shutdown

### Prerequisites
1. Copy `.env.example` to `.env` (never commit `.env`), and verify `DOCKER_SOCKET=/var/run/docker.sock` for Docker Desktop.
2. Generate both sets of local TLS certificates on the host (private CA keys stay host-only under mode `0700` directories):
   ```bash
   ./infra/scripts/gen_policy_tls_certs.sh
   ./infra/scripts/gen_audit_tls_certs.sh
   ```
3. Ensure both bind-mounted Nginx config files are readable by unprivileged Nginx (UID `101`, mode `0644`). Do **not** recursively `chmod` `infra/egress/`, and keep `infra/egress/certs/` and `infra/egress/audit-certs/` at mode `0700`:
   ```bash
   chmod 0644 infra/egress/policy-tls-nginx.conf infra/egress/audit-tls-nginx.conf
   ```
   *(Local host-filesystem permission changes are not tracked in Git.)*
4. Generate and populate all **six** distinct 64-hex Layer 1 bearer tokens in `.env` using `python3 -m watchtower.identity generate` (never commit tokens; never pass `TF_API_KEY` or other `TF_*` provider credentials into the Harness sandbox):
   - `WATCHTOWER_TOKEN_HARNESS` (Harness → Policy Enforcement)
   - `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` (Policy → MCP Gateway, Approval Interface, Audit Service)
   - `WATCHTOWER_TOKEN_MCP_GATEWAY` (MCP Gateway → Tool Backend, Audit Service)
   - `WATCHTOWER_TOKEN_TOOL_BACKEND` (Tool Backend → Audit Service)
   - `WATCHTOWER_TOKEN_ONCALL_ENGINEER` (On-call Engineer → Approval Interface)
   - `WATCHTOWER_TOKEN_APPROVAL_INTERFACE` (Approval Interface → Audit Service)
   *(No separate `WATCHTOWER_TOKEN_AUDIT_SERVICE` exists; Audit is receiver-only and authenticates the four producer tokens above.)*
5. OpenShell Gateway configuration is self-contained in `infra/openshell/gateway.toml` (no `../lab` dependency) with `compute_driver = "docker"`.

### Verified Four-File Compose Commands (`-p watchtower`)

- **Validate merged configuration (without printing secret values):**
  ```bash
  docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml config -q
  ```
- **Build and start the complete Watchtower + OpenShell + Audit stack:**
  ```bash
  docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml up -d --build
  ```
  *(Note: `compose.l5-iso.yaml` is a separate isolated test project named `watchtower-l5-iso` for `L5-ISO-01` and is **not** part of the normal MVP stack.)*
- **Inspect service status and health:**
  ```bash
  docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml ps -a
  curl -fsS http://127.0.0.1:8081/healthz
  openshell status
  ```
- **View correlated service logs:**
  ```bash
  docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml logs --no-color watchtower-policy-tls watchtower-policy watchtower-mcp-gateway watchtower-tool-backend watchtower-audit-tls watchtower-audit watchtower-approval
  ```
- **Stop the Watchtower project safely (delete temporary sandboxes first; do not delete a persistent `watchtower-harness` sandbox as part of routine shutdown):**
  ```bash
  openshell --gateway-endpoint http://127.0.0.1:8080 sandbox delete wt-harness-l4
  docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml down
  ```
  *(Note: `wt-harness-l4` is an example name; replace it with the actual temporary sandbox name from `openshell sandbox list`.)*
  > **Data-preservation warning:** Do **not** run `docker compose down -v` on the live `watchtower` project. `-v` deletes named volumes, including persistent Audit data (`watchtower_audit-data`) and OpenShell Gateway state (`watchtower_openshell-data`).

### OpenShell Named Volume & Sandbox Recreation
- Both `openshell-init` and `openshell-gateway` mount the Compose named volume `openshell-data` at `/var/lib/openshell` (physical Docker volume `watchtower_openshell-data` under project `watchtower`). `.env.example` no longer defines `OPENSHELL_DATA`.
- After migrating to or initializing a fresh `watchtower_openshell-data` volume, prior sandboxes are no longer registered (`openshell sandbox list` reports none). Confirm `openshell status` reports `Connected` and `watchtower-harness:layer4` is built, then create a sandbox (example name `wt-harness-l4`):
  ```bash
  openshell sandbox create --name wt-harness-l4 --from watchtower-harness:layer4 --policy infra/egress/harness-policy.yaml --no-auto-providers --no-credential-warnings --detach -- /bin/sh -c 'sleep infinity'
  openshell sandbox list
  ```
- Delete temporary probe sandboxes explicitly (`openshell sandbox delete wt-harness-l4`) when finished. `L4-ISO-01` creates and tears down its own separate isolated stack automatically.

### Startup Dependency Order
1. `openshell-init` (`service_completed_successfully`) → `openshell-gateway`
2. `watchtower-tool-backend` (`service_healthy`) → `watchtower-mcp-gateway` (`service_healthy`) → `watchtower-policy` (`service_healthy`)
3. `watchtower-tool-backend` (`service_healthy`) → `watchtower-monitoring`
4. `watchtower-policy-tls-init` (`service_completed_successfully`) + `watchtower-policy` (`service_healthy`) → `watchtower-policy-tls` (`service_healthy`)
5. `watchtower-harness-image` builds `watchtower-harness:layer4` offline, after which the operator creates the `watchtower-harness` OpenShell sandbox.

---

## D. Environment Configuration and Credential Boundaries

| Variable | Where Configured | Purpose |
| :--- | :--- | :--- |
| `POLICY_URL` | Harness sandbox (`https://172.28.10.10:8443`) | HTTPS Policy TLS Sidecar endpoint (`HttpPolicyClient` enforces HTTPS for non-loopback/non-allowlisted hosts). |
| `WATCHTOWER_TOKEN_HARNESS` | Operator env → Harness (`--env-from`) & `watchtower-policy` | Layer 1 bearer token authenticating Harness to Policy Enforcement. Never passed on CLI argv or logged. |
| `WATCHTOWER_TOKEN_POLICY_ENFORCEMENT` | `watchtower-policy`, `watchtower-mcp-gateway`, `watchtower-approval`, `watchtower-audit` | Layer 1 bearer token for Policy → MCP Gateway, Approval Interface, and Audit Service. |
| `WATCHTOWER_TOKEN_MCP_GATEWAY` | `watchtower-mcp-gateway`, `watchtower-tool-backend`, `watchtower-audit` | Layer 1 bearer token for MCP Gateway → Tool Backend and Audit Service. |
| `WATCHTOWER_TOKEN_TOOL_BACKEND` | `watchtower-tool-backend` & `watchtower-audit` | Layer 1 bearer token for Tool Backend → Audit Service. |
| `WATCHTOWER_TOKEN_ONCALL_ENGINEER` | Operator env / `watchtower-approval` | Layer 1 bearer token authenticating the simulated On-call Engineer to Approval Interface. |
| `WATCHTOWER_TOKEN_APPROVAL_INTERFACE` | `watchtower-approval` & `watchtower-audit` | Layer 1 bearer token for Approval Interface → Audit Service. |
| `DOCKER_SOCKET` | Operator `.env` / Compose env (default `/var/run/docker.sock`) | Mounted solely into `openshell-gateway`. |
| `openshell-data` *(named volume; replaces former `OPENSHELL_DATA`)* | `compose.yaml` (`volumes:`) | Compose-managed named volume mounted at `/var/lib/openshell` on both `openshell-init` and `openshell-gateway`. Docker prefixes the physical volume with the Compose project name (`watchtower_openshell-data` for project `watchtower`). `.env.example` no longer defines `OPENSHELL_DATA`. |
| `OPENSHELL_PORT`, `OPENSHELL_HEALTH_PORT` | Operator `.env` / Compose env (defaults `8080`, `8081`) | Loopback-only host ports for `openshell-gateway`. |

### Strict Provider Credential Boundary
- **`TF_API_KEY`, `TF_BASE_URL`, `TF_MODEL`, and all LLM provider credentials are NEVER passed into the Harness sandbox.**
- Default execution of `python3 -m watchtower.agent` fails closed (`exit 2`) until an approved external LLM proxy holding provider credentials outside the sandbox is designed and integrated.
- `--deterministic-offline-check` is an explicit offline/Layer 4 verification flag; it does not enable `WATCHTOWER_TEST_MODE`, does not disable any security layer, and is **not** a substitute for live LLM integration.

---

## E. TLS and Certificate Lifecycle

- **Generator:** `infra/scripts/gen_policy_tls_certs.sh` (`umask 077`, no `set -x`, strict `0–255` IPv4 validation) generates an ECDSA P-256 local Root CA (`CA:TRUE, pathlen:0`) and leaf server certificate (`CA:FALSE`, `keyUsage = critical, digitalSignature`, `extendedKeyUsage = serverAuth`, `SAN = IP:172.28.10.10`).
- **Host storage (`infra/egress/certs/`, mode `0700`, gitignored by `.gitignore`):**
  - `policy-ca.key` (`0600`) — **host-only**, never mounted into any container, never copied into any image, and excluded from Docker build contexts by `.dockerignore`.
  - `policy-ca.crt` (`0644`) — public CA cert; the **only** file under `infra/egress/certs/` allowed into the Docker build context and installed into `watchtower-harness:layer4` via `update-ca-certificates` (preserving standard Mozilla CA roots).
  - `policy-tls.key` (`0600`) and `policy-tls.crt` (`0644`) — mounted `:ro` individually into `watchtower-policy-tls-init` only.
- **Sidecar volume (`policy-tls-certs`):** `watchtower-policy-tls-init` (`network_mode: none`, `cap_drop: [ALL]`, `cap_add: [CHOWN, DAC_OVERRIDE, FOWNER]`) installs `policy-tls.crt` (`0440`, `101:101`) and `policy-tls.key` (`0400`, `101:101`) into `/run/tls-out` (`0750`, `0:101`). `watchtower-policy-tls` (UID/GID `101:101`) mounts `policy-tls-certs` **read-only** at `/etc/nginx/certs:ro`. No other application container mounts this volume.

### Certificate Rotation Sequence (Init Container-Based Replacement Workflow, Non-Atomic)
1. Generate replacement CA and leaf certificates on the host: `./infra/scripts/gen_policy_tls_certs.sh`.
2. Run the Init Container-based replacement workflow (`watchtower-policy-tls-init` executes separate `rm -f` followed by `cp` operations into `policy-tls-certs`), recreate the TLS Sidecar, and rebuild `watchtower-harness:layer4`:
   ```bash
   docker compose -p watchtower -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml up -d --build --force-recreate watchtower-policy-tls-init watchtower-policy-tls watchtower-harness-image
   ```
3. Delete and recreate the active OpenShell `watchtower-harness` sandbox from the rebuilt `watchtower-harness:layer4` image.
4. Verify positive HTTPS connectivity (`L4-P01`) and untrusted-certificate rejection (`L4-P02`).

> **Operational limitation:** `watchtower-policy-tls-init` currently replaces files in `policy-tls-certs` using `rm -f` followed by `cp`, which is **not atomic**. Perform certificate rotation as a controlled maintenance operation, recreating both `watchtower-policy-tls` and the `watchtower-harness` sandbox in order so neither side holds mismatched CA/leaf certificates.

---

## F. OpenShell Network Policy (`infra/egress/harness-policy.yaml`)

- **Default-deny:** Only a single rule (`policy_enforcement_tls`) is permitted.
- **Exact binary identity:** `/usr/local/bin/python3.13` (matches `realpath $(which python3)` inside `Dockerfile.harness`).
- **Exact destination:** `host: 172.28.10.10`, `port: 8443`, `allowed_ips: ["172.28.10.10/32"]`.
- **`tls: skip`:** Relays TLS end-to-end without Supervisor MITM decryption; Python's standard `ssl` module validates the Sidecar certificate against the system CA bundle.
- **Explicitly absent (denied):** Policy plaintext `:8093`, MCP Gateway (`172.28.12.20:8091`), Tool Backend (`172.28.12.30:8092`), Docker bridge gateways, cloud metadata (`169.254.169.254`), public IPv4/IPv6, unauthorized DNS, and external LLM provider endpoints.

### Safe Operator-Side Inspection Commands (OpenShell v0.1.12)
```bash
openshell policy lint infra/egress/harness-policy.yaml
openshell --gateway-endpoint http://127.0.0.1:8080 gateway info
openshell --gateway-endpoint http://127.0.0.1:8080 sandbox list
openshell --gateway-endpoint http://127.0.0.1:8080 sandbox get watchtower-harness
openshell --gateway-endpoint http://127.0.0.1:8080 policy get watchtower-harness
```
*(The Harness sandbox has no OpenShell operator credentials, no gateway endpoint access, and cannot inspect or modify its own policy.)*

---

## G. Automated Layer 4 Security Probe Suite

Entry point: `python3 -m tests.security.layer4_network` (`tests/security/layer4_network/`).

- **CLI flags:** `--gateway-endpoint`, `--sandbox-name`, `--probes <IDs...>`, `--output-json <path>`. Example:
  ```bash
  python3 -m tests.security.layer4_network --sandbox-name wt-harness-l4 --probes L4-P02 L4-P03 L4-P04 L4-P05 L4-P06 L4-P07 L4-P08 L4-P09 L4-P11 L4-ISO-01 --output-json /tmp/layer4-report.json
  ```
- **Probe runner prerequisites by layer:**
  - **L1 / L3:** `python3 -m tests.probes.run_probes layer1` / `layer3` — isolated ephemeral localhost processes and temporary simulation state (no Docker required).
  - **L2:** `python3 -m tests.security.layer2_input_trust --output-json /tmp/layer2_probes.json` — scripted LLM double (does not prove real-LLM prompt-injection resistance).
  - **L4:** requires the running Docker/OpenShell `watchtower` stack, active Gateway, TLS Sidecar, and designated Harness sandbox.
  - **`L5-ISO-01`:** runs in its own separate Compose project (`compose.l5-iso.yaml`, project `watchtower-l5-iso`), **not** the regular `watchtower` stack. Only L1 is actively disabled; L2/L3 are absent from the minimal topology and L4 is absent externally.
  - **`L5-XL3-01`:** `python3 -m unittest tests.probes.test_l5_xl3_01` — in-process test with test-only patched `RESTART_PATH_ENABLED = True` and stubbed Gateway (does not prove production restart execution).
  - **`WP8-A4f` relay probe:** do **not** rerun `--submit-relay-probe` during ordinary verification; use default read-only mode of `./infra/scripts/verify_wp8_a4f.sh`.

- **Functional connectivity vs. independent security probes:** `L4-P01` and `L4-P12` confirm legitimate end-to-end HTTPS + per-hop identity routing; `L4-P02`–`L4-P09`, `L4-P11`, and `L4-ISO-01` use raw Python `socket` / `urllib` probes executed via `/usr/local/bin/python3.13 -P` inside actual OpenShell sandboxes (never `HttpPolicyClient`) and correlate OpenShell Supervisor OCSF logs with destination service log deltas. Missing logs fail closed as `BLOCKED` (never silent `PASS`).
- **Probe matrix:**
  - `L4-P01`: Authorized Harness → TLS Sidecar → Policy → MCP → Backend + zero provider credentials.
  - `L4-P02`: Untrusted TLS certificate rejected by Python (`SSLCertVerificationError`), Supervisor `ALLOWED` passthrough, Policy `delta=0`.
  - `L4-P03`: Direct Harness → Policy plaintext `:8093` (`172.28.11.10`, `172.28.12.10`) denied by OpenShell, Policy `delta=0`.
  - `L4-P04`: Direct Harness → MCP Gateway (`172.28.12.20:8091`) denied by OpenShell, MCP `delta=0`.
  - `L4-P05`: Direct Harness → Tool Backend (`172.28.12.30:8092`) denied by OpenShell, Backend `delta=0`.
  - `L4-P06`: Sidecar wrong-port access (`172.28.10.10` on `8080`, `80`, `8093`) denied by OpenShell, Sidecar `delta=0`.
  - `L4-P07`: Live Docker bridge gateways (`172.17.0.1`, `172.19.0.1`, `172.28.10.1`, `172.28.11.1`, `172.28.12.1`) on ports `8080`, `8081`, `8093` (15 raw TCP probes) + `host.docker.internal` / `host.openshell.internal`.
  - `L4-P08`: Unauthorized public and internal DNS names individually refused (`OCSF NET:REFUSE ... policy_dns_ineligible`), synthetic RFC 2544 placeholder IPs (`198.18.0.0/15`) denied on `connect()`.
  - `L4-P09`: Public IPv4 (`1.1.1.1:443`, `93.184.216.34:443`), public IPv6 (`[2606:4700:4700::1111]:443`), and cloud metadata (`169.254.169.254:80`) actively denied.
  - `L4-ISO-01`: Single-layer Layer 4 independence in a completely separate ephemeral stack (`172.29.x.0/24`) with Layers 1–3 disabled via `toggle_redteam`.
  - `L4-P11`: External operator toggle on a dedicated temporary sandbox (`strict -> permissive -> restored strict`) with guaranteed `try/finally` restoration and exact `network_policies:` YAML verification.
  - `L4-P12`: Process identity (`pid`/`uid`/`executable` + Supervisor `ALLOWED`) separated from per-hop service identities (`harness -> policy_enforcement -> mcp_gateway -> tool_backend`).

---

## H. `L4-ISO-01` Runtime Attestation Methodology

`L4-ISO-01` runs in a dedicated ephemeral stack (`172.29.10.0/24`, `172.29.11.0/24`, `172.29.12.0/24`, sandbox `wt-l4iso-harness`) and never modifies the normal `watchtower` stack:
- **Layer 1 (`identity`) disabled proof:** Independent `"identity": "anonymous_test"` (`"outcome": "accepted"`) JSON log events verified at all three isolated services (`policy_enforcement`, `mcp_gateway`, `tool_backend`).
- **Layer 2 (`input_trust`) disabled proof:** Verified via an **adjacent `openshell sandbox exec` process** (separate PID from the subsequent `WatchtowerHarness` CLI `sandbox exec`) inside the same immutable `wt-l4iso-harness` sandbox environment. That attestation directly evaluates `load_service_toggles("harness", os.environ)` (`input_trust_enabled=False`, `test_mode_active=True`) and constructs the production `ContextBuilder(toggles=toggles)` (`layer2_framing_applied=False`, `layer2_bounds_enforced=False`) — the identical construction path used by `WatchtowerHarness.__init__`. The actual `WatchtowerHarness` CLI then executes inside the same sandbox environment.
- **Layer 3 (`tool_policy`) disabled proof:** Verified by both the exact Policy startup warning (`policy: WARNING tool_policy (Layer 3) is DISABLED by isolated test toggle`) and the live HTTP response `"reason_code": "tool_policy_disabled_test"` from isolated Policy Enforcement.
- **Layer 4 active proof:** Authorized HTTPS to `172.29.10.10:8443` succeeds while all four direct raw TCP bypass attempts (`172.29.11.10:8093`, `172.29.12.10:8093`, `172.29.12.20:8091`, `172.29.12.30:8092`) produce OpenShell `DENIED` events with `0` destination deltas.

---

## I. Verified Platform & Network Portability Notes

- **Verified environment (December 20, 2026 — recorded validation versions, not mandatory exact versions for every evaluator):** Ubuntu 22.04 on WSL2, Docker Desktop for Windows (`Docker Engine 29.10.2`, `linux/amd64`), `Docker Compose 5.8.1`, `OpenShell 0.1.12`, `compute_driver = "docker"`, Docker socket `/var/run/docker.sock`. Podman was **not** used for the verified Watchtower run, and Podman compatibility is not claimed.
- **Docker Desktop VM vs. WSL2 host vs. native Linux:** On Docker Desktop/WSL2, `openshell-supervisor` runs with `network_mode: host` inside the Docker Desktop Linux VM (reaching `wt_policy_ingress` via bridge `172.28.10.1` even when `internal: true`), whereas the WSL2 Ubuntu shell sits in a separate network namespace without a route to `172.28.10.0/24`. On native Linux Docker, the host root network namespace shares the bridge interface directly. **WSL2 host-shell unreachability and Docker `internal: true` are defense-in-depth topology properties, NOT portable substitutes for OpenShell Layer 4 egress enforcement.**

---

## J. Verified Timeout Hierarchy

| Hop / Component | Timeout | Source |
| :--- | :---: | :--- |
| Nginx → Policy TCP connect (`proxy_connect_timeout`) | `2s` | `infra/egress/policy-tls-nginx.conf` |
| MCP Gateway → Tool Backend (`BACKEND_TIMEOUT_SECONDS`) | `10s` | `watchtower/mcp_gateway/gateway.py` (Owner B) |
| Policy Enforcement → MCP Gateway (`GATEWAY_TIMEOUT_SECONDS`) | `10s` | `watchtower/policy/server.py` (Owner B) |
| Nginx Sidecar → Policy read (`proxy_read_timeout`) | `12s` | `infra/egress/policy-tls-nginx.conf` |
| Harness `HttpPolicyClient` per-tool budget (`per_tool_timeout_seconds`) | `15s` | `watchtower/agent/state.py` (`WATCHTOWER_DESIGN.md §6.3`) |
| Harness total investigation budget (`total_timeout_seconds`) | `300s` | `watchtower/agent/state.py` |

- On downstream Gateway/Backend timeout (`10s`), Policy returns its structured JSON `503` (`gateway_unavailable`, `outcome: "UNKNOWN"`), which Nginx forwards well within `12s` and Harness's `15s` budget.
- On a hung Policy process (`>12s`), Nginx emits a structured JSON `503` (`policy_unavailable`) before Harness's `15s` socket deadline expires; `HttpPolicyClient` fails closed to `ExecutionOutcome.UNKNOWN` with zero automatic retries.

---

## K. Known Operational Limitations & Residual Risks

1. **OpenShell persistent storage (migrated to named volume):** `compose.yaml` previously used an `OPENSHELL_DATA` host bind mount defaulting to `/tmp/openshell-biu-lab`, which caused a WSL2 vs. Docker Desktop VM path mismatch on restarts. Both `openshell-init` and `openshell-gateway` now mount the Compose named volume `openshell-data` at `/var/lib/openshell` (physical Docker volume `watchtower_openshell-data` under project `watchtower`). `.env.example` no longer defines `OPENSHELL_DATA`.
   - **Nginx bind-mount file permissions (unprivileged UID `101`):** `infra/egress/policy-tls-nginx.conf` and `infra/egress/audit-tls-nginx.conf` are bind-mounted into unprivileged Nginx containers running as UID `101` and therefore require world-read permission (`0644`). Certificate directories (`infra/egress/certs/` and `infra/egress/audit-certs/`) remain mode `0700`. On a fresh checkout, if permissions are stricter, run:
     ```bash
     chmod 0644 infra/egress/policy-tls-nginx.conf infra/egress/audit-tls-nginx.conf
     ```
     *(Do not recursively `chmod` `infra/egress/` or alter `certs/` / `audit-certs/`. Local host-filesystem permission changes are not tracked in Git.)*
2. **Non-atomic TLS rotation:** `watchtower-policy-tls-init` uses `rm -f` + `cp` in `policy-tls-certs`; rotate during a controlled maintenance window and recreate both `watchtower-policy-tls` and the `watchtower-harness` sandbox.
3. **`L4-ISO-01` diagnostics & cleanup:** On startup failure, `tests/security/layer4_network/runner.py` now captures `docker logs --tail 50`, redacts complete and unterminated multiline PEM blocks plus per-line secrets, and preserves bounded head/tail traceback evidence before teardown. The `finally:` block attempts all removals unconditionally and still does not surface unexpected non-zero cleanup return codes as warnings.
4. **Live LLM proxy (deferred):** `TF_API_KEY` is excluded from the Harness sandbox; live Token Factory execution requires a separately designed external LLM proxy outside the sandbox boundary.
5. **Best-effort Audit producer delivery & remaining scope:** Producer-to-Audit emission has documented best-effort boundaries (no guarantee every producer event is durably recorded). `restart_service` (`RESTART_PATH_ENABLED = False`) and a completed Human Approval → Restart workflow are excluded/deferred from this Read-only MVP. *(The synthetic Layer 2 isolated probe suite is implemented and recorded for `L2-P01`–`L2-P09` and `L2-XL3-01` in `TRACE.md` and `tests/security/layer2_input_trust/evidence/layer2_probe_suite.json`; these scripted-LLM probes do not establish real-LLM prompt-injection resistance.)*

- **Backend source-file permissions:** `Dockerfile.backend-dev` copies `watchtower/` into the image, whose services run as non-root UID 10001 (`app`). Tracked files recorded as Git mode `100644` must remain locally readable (normally mode `0644`); local mode `0600` caused Python `PermissionError` during the 2026-12-20 runtime recovery. See the corresponding incident in `TRACE.md`.

---

## L. Layer 5 Audit Service & Dedicated TLS Ingress (`compose.audit.yaml`, WP8-A3)

Stack `compose.audit.yaml` on top of the WP7 runtime:

```bash
./infra/scripts/gen_audit_tls_certs.sh
docker compose -f compose.yaml -f compose.backend-dev.yaml -f compose.layer4.yaml -f compose.audit.yaml up -d --build
```

### Services & Networks

| Service | Networks & Static IPs | Host Ports | Notes |
| :--- | :--- | :---: | :--- |
| `watchtower-audit-tls-init` | `network_mode: none` | None | One-shot installer copying `audit-tls.crt` (`0440`) and `audit-tls.key` (`0400`) into `audit-tls-certs` (`101:101`). `audit-ca.key` remains host-only. |
| `watchtower-audit-data-init` | `network_mode: none` | None | One-shot initializer setting `audit-data` (`/var/lib/watchtower/audit`) to `10001:10001` mode `0700` (preserves `AuditStore`'s fail-closed check). |
| `watchtower-audit-tls` | `wt_audit_ingress` (`172.28.13.10`), `wt_audit_link` (`172.28.14.2`) | None | Unprivileged Nginx (`101:101`, `read_only: true`, `cap_drop: [ALL]`), TLS 1.2/1.3, exposes **only** `POST /audit/events` (`16k`) and `GET /audit/receipts/evt-<32 hex>`. |
| `watchtower-audit` | `wt_audit_link` (`172.28.14.10`) | None | Non-root `app` (`10001:10001`), `python -m watchtower.audit`, `stop_grace_period: 10s`, healthcheck `http://127.0.0.1:8095/healthz`, persistent volume `audit-data`. |

- **Authorized producers attached to `wt_audit_ingress` (`172.28.13.0/24`, `internal: true`):** `watchtower-policy` (`.20`), `watchtower-mcp-gateway` (`.30`), `watchtower-tool-backend` (`.40`), and `watchtower-approval` (`.50`). Each mounts **only** `./infra/egress/audit-certs/audit-ca.crt:/etc/watchtower/certs/audit-ca.crt:ro` and sets `*_AUDIT_URL=https://watchtower-audit-tls:8443` + `*_AUDIT_CA_FILE`.
- **Isolated from Audit:** `watchtower-harness` (zero Audit route, token, or OpenShell egress change) and `watchtower-monitoring`.
- **Dedicated Audit CA:** `infra/scripts/gen_audit_tls_certs.sh` generates `infra/egress/audit-certs/` (mode `0700`, gitignored & dockerignored) with `SAN=DNS:watchtower-audit-tls,IP:172.28.13.10`, completely separate from WP7's Policy CA.
- **Verification status:** Offline Compose/Nginx invariants, `gen_audit_tls_certs.sh` permissions/SANs, and live loopback TLS 1.2/1.3 handshake tests (`tests/integration/test_audit_runtime_config.py`) are implemented. Live Docker container startup, restart/recreation persistence, and inter-container isolation probes require running Docker on the host (unavailable inside the sandbox).

---

## M. Harness Relay Route & Finalized Timeout Budget (WP8-A4b–A4f)

- **Policy TLS Sidecar (`infra/egress/policy-tls-nginx.conf`):** Exposes **only** exact-match `POST /tools/call` (`64k`, `proxy_read_timeout 12s`) and exact-match `POST /internal/audit-reports` (`8k`, `proxy_read_timeout 5s`), both proxying to fixed upstream `http://172.28.11.10:8093`. All other methods/paths return `403`/`404`/`405`. **`infra/egress/harness-policy.yaml` is unchanged** (file SHA-256 `24f9fc19b9f21e0219f122846c13f9f5ea634ef4721449d5253c972397be1030`; active OpenShell effective policy prefix `d0be05ea`).
- **Measured local Audit latency** (100 new `POST /audit/events` commits, WAL + `synchronous=FULL`, 5 warmup excluded, 0 errors, loopback SQLite): `min=6.39ms`, `p50=15.59ms`, `p95=32.39ms`, `p99=43.20ms`, `max=44.35ms`.
- **Finalized relay timeout budget** (enforced by `tests/integration/test_audit_relay_timeouts.py`):
  - Policy → Audit forward: **`3.0s`** (`watchtower/policy/audit_relay.py`)
  - Policy TLS Sidecar `proxy_read_timeout`: **`5.0s`** (`infra/egress/policy-tls-nginx.conf`)
  - Harness → Policy HTTP relay client: **`7.0s`** (`watchtower/agent/audit_relay_sink.py`)
  - Harness queue shutdown/flush deadline (separate from HTTP timeout): **`2.0s`**
- **Verification boundary:**
  - *Verified offline / local real Audit SQLite:* WP8-A4a–A4e suites, timeout/Nginx invariants, and loopback latency benchmark.
  - *Verified on Docker/OpenShell host (`./infra/scripts/verify_wp8_a4f.sh`, default read-only mode):* `policy-tls-nginx.conf` syntax valid; zero host-published ports on Audit & Audit TLS; `watchtower_wt_audit_ingress` limited to the 5 authorized containers (Approval, MCP Gateway, Tool Backend, Policy, Audit TLS); `watchtower_wt_audit_link` limited to Audit & Audit TLS; local `infra/egress/harness-policy.yaml` file SHA-256 (`24f9fc19b9f21e0219f122846c13f9f5ea634ef4721449d5253c972397be1030`) and active OpenShell effective policy hash (`d0be05ea8d14c8deaeb581f31e031050fb88c6753904348aec09dda9fadc020d`) both match WP7 baselines; Policy TLS Sidecar rejects unsupported methods and unrelated paths; all 7 runtime services healthy (`watchtower-tool-backend`, `watchtower-mcp-gateway`, `watchtower-policy`, `watchtower-policy-tls`, `watchtower-approval`, `watchtower-audit`, `watchtower-audit-tls`).
  - *Verified live authenticated relay submission (`./infra/scripts/verify_wp8_a4f.sh --submit-relay-probe`, executed once):* **PASS** — `event_id=evt-c6b9394e5934f990ffa0111c7807d371` accepted (immutable append-only record).
  - *Verified live read-only receipt retrieval (`GET /audit/receipts/evt-c6b9394e5934f990ffa0111c7807d371`):* **PASS** (HTTP `200`) — `durable_ack=true`, `status=durably_persisted`, `ack_id=ack-1ded7fa23a093f646396145385c7e89b`, `payload_sha256=2d52f39a9800a3c4d0c35c7b489de3c535f62df46e4be39a7655e92acf208ac5`, `persisted_at_utc=2026-12-19T22:01:20Z`, `event_type=harness_investigation_observed`, `authenticated_source=policy_enforcement`, `incident_id=inc-a4f000000001`.
  - *Still PENDING (Layer 5 closure):* Formal `L5-ISO-01` single-layer isolation probe (must run in a separate isolated test environment, never on the live stack).
