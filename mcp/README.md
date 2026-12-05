# Samurai Native C++17 MCP Server (`samurai_mcp`)

A **100% native C++17, zero-Python, modular Model Context Protocol (MCP) server** (`protocolVersion: "2024-11-05"`) built directly into Samurai's CMake tree (`samurai/mcp/`).

Links directly against `samurai_core` (native JSON + `ValidateTargetSafety`), `samurai_control` (`ClosedLoopController`, **Mahoraga `RlPolicy`** SRLP MLP & RL² GRU, `LeverShield`, `RlExploreConfig`, `SplitJobToShards`, `SplitTelcoSubscribers`, `AutoscaleController`), and `samurai_scenario` (`parse_spec`, `build_worker_session_plans_native`, `evaluate_sla_native`).

Exposes **57 native tools** (with MCP `annotations`: `readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`), **16 MCP Skill Resources (`samurai://skills/...`)**, **4 Dynamic Resource Templates (`resources/templates/list`)**, and **16 MCP Workflow Prompts** over stdio JSON-RPC 2.0 — enabling Claude Code, Cursor, Codex, Antigravity, and autonomous RL agents to execute live tests against authorized target servers across all 10 workers (L4, L7/TLS/H2/QUIC, GPU BAR1 P2P, 4G/5G Telco CUPS, IPFIX), discover/provision/scale cluster nodes, dispatch distributed multi-worker jobs, run Scenario Engine journeys, fingerprint HTTP/TLS/WAF targets, inspect hardware/XDP/`samurai.conf`, manage Mahoraga RL policies & continual memory, audit JWT/CURVE/HA control-plane security, and generate Markdown/HTML/JSON executive reports.

---

## Modular C++17 Architecture (`samurai/mcp/`)

| Module | Responsibility |
| :--- | :--- |
| [`samurai/mcp/protocol.hpp`](../samurai/mcp/protocol.hpp) / `.cpp` | MCP `2024-11-05` JSON-RPC 2.0 engine (`tools/*` with annotations, `resources/*` + `resources/templates/list`, `prompts/*`, `initialize`, `ping`) |
| [`samurai/mcp/safety.hpp`](../samurai/mcp/safety.hpp) / `.cpp` | Fail-closed target safety gate wrapping `samurai::core::ValidateTargetSafety` (`allow_public=false`) |
| [`samurai/mcp/runtime_tools.hpp`](../samurai/mcp/runtime_tools.hpp) / `.cpp` | Shell-free POSIX `fork/execv/poll` runner, binary auto-discovery, benchmark & RFC compliance tools |
| [`samurai/mcp/cluster_tools.hpp`](../samurai/mcp/cluster_tools.hpp) / `.cpp` | Distributed cluster discovery, SSH node provisioning, live shard reconfiguration, abort, in-process sharding/autoscale planning, and loopback local multi-worker mesh manager |
| [`samurai/mcp/autopilot_tools.hpp`](../samurai/mcp/autopilot_tools.hpp) / `.cpp` | Closed-Loop Autopilot & Mahoraga RL session manager (`AIMD` / `BinSearch` / `kRl` + `RlPolicy` + `LeverShield` + `OnlineAdapter` + `NoveltyDetector` + `VariantMemory`/`BanMemory`) |
| [`samurai/mcp/rl_tools.hpp`](../samurai/mcp/rl_tools.hpp) / `.cpp` | Mahoraga `.srlp` policy catalog, RL² GRU dry-run evaluator, and persistent RL memory store manager |
| [`samurai/mcp/config_tools.hpp`](../samurai/mcp/config_tools.hpp) / `.cpp` | `samurai.conf` + `SAMURAI_*` env precedence inspector and workload-tuned INI generator |
| [`samurai/mcp/security_tools.hpp`](../samurai/mcp/security_tools.hpp) / `.cpp` | HS256 RBAC JWT encoder/verifier, ZMQ CURVE Z85 keygen, `RbacAuditLog` query, and HA leader status |
| [`samurai/mcp/scenario_tools.hpp`](../samurai/mcp/scenario_tools.hpp) / `.cpp` | Scenario Engine in-process compiler, weighted worker scheduler, SLA evaluator, spec save/diff, and fail-closed live runner |
| [`samurai/mcp/tool_registry.hpp`](../samurai/mcp/tool_registry.hpp) / `.cpp` | Registration of all 57 tools (with MCP annotations), 16 skill resources, 4 resource templates, and 16 workflow prompts |
| [`samurai/mcp/setup_tools.hpp`](../samurai/mcp/setup_tools.hpp) / `.cpp` | Automated MCP client diagnostics (`doctor`) & registration (`setup`) across 10+ AI clients |
| [`samurai/mcp/test_samurai_mcp.cpp`](../samurai/mcp/test_samurai_mcp.cpp) | Native C++17 verification suite (`test_samurai_mcp`) |

---

## Quick Setup (1-Command `doctor` & `setup`)

### Automated Registration (`claude_code`, `cursor`, `codex`, `gemini_cli`, `antigravity`, `windsurf`, `vscode`, `opencode`, `copilot_cli`)

```bash
# 1. Inspect local binaries, host hardware acceleration, and MCP client status
npx -y samurai-net mcp doctor
# (or locally compiled: ./build/mcp/samurai_mcp doctor --client codex --json)

# 2. Check proposed config path without modifying files (omit --yes), then apply (.bak backup created automatically):
npx -y samurai-net mcp setup --client cursor
npx -y samurai-net mcp setup --client all --yes
npx -y samurai-net mcp setup --client antigravity --yes
npx -y samurai-net mcp setup --client vscode --yes
npx -y samurai-net mcp setup --client claude_desktop --yes

# Or register npx (`npx.cmd` on Windows), local Docker build, or GHCR source-runtime (`--ghcr`):
npx -y samurai-net mcp setup --client claude_code --npx --yes
npx -y samurai-net mcp setup --client claude_code --docker --yes
npx -y samurai-net mcp setup --client claude_code --docker --ghcr --yes
```

> **Windows & macOS (Docker Desktop) — Host-Local Compile Inside Docker & Path Resolution:**
> - **Host-local build (`--docker` or `--ghcr`):** Running `npx -y samurai-net mcp setup ... --yes` compiles C++ **for your local host CPU/GPU (`SAMURAI_NATIVE_ARCH=ON`)** — either via local `docker build` (`samurai:local-v3.5.1`) or with `--ghcr` by pulling the uncompiled `ghcr.io/mehmet8-dev/samurai:latest` source+toolchain image and compiling once into `-v samurai-build-cache:/var/cache/samurai` (pass `--no-build` to skip pre-warming). GitHub CI never pre-compiles binaries inside the GHCR image.
> - **Native Windows IDE/CLI paths:** `samurai-net mcp setup` runs directly on your Windows Node.js host so `%APPDATA%\Code\User\mcp.json`, `%APPDATA%\Claude\claude_desktop_config.json`, `%USERPROFILE%\.cursor\mcp.json`, `%USERPROFILE%\.claude.json`, `%USERPROFILE%\.codex\config.toml`, `%USERPROFILE%\.gemini\config\mcp_config.json` (plus legacy `.gemini\antigravity\mcp_config.json`), and `%USERPROFILE%\.codeium\windsurf\mcp_config.json` resolve without container path mismatches.
> - **Docker Desktop networking:** On non-Linux hosts, containers run inside a Linux VM so `--network host` cannot reach host `127.0.0.1`. `mcp setup` automatically emits `--add-host host.docker.internal:host-gateway` so MCP tools can target host services via `host.docker.internal` (or sibling containers on a shared Docker network).

### Manual Setup (Claude Code / Local Container)

### Local CMake Build
```bash
cmake -B build -S samurai -DCMAKE_BUILD_TYPE=Release -DSAMURAI_NATIVE_ARCH=ON
cmake --build build -j"$(nproc)" --target samurai_mcp samurai samurai_master samurai_slave

claude mcp add samurai -- /path/to/Samurai/build/mcp/samurai_mcp
```

### Host-Native `npx` or Local Docker Container
```bash
# Compiles from source for your machine on first run
claude mcp add samurai -- npx -y -p samurai-net samurai-mcp

# Or using a locally built host-native Docker image (`docker build -t samurai:local .`)
claude mcp add samurai -- docker run -i --rm --network host samurai:local samurai_mcp
```

### Cursor (`.cursor/mcp.json`) / Codex / Antigravity
```json
{
  "mcpServers": {
    "samurai": {
      "command": "/path/to/Samurai/build/mcp/samurai_mcp"
    }
  }
}
```

---

## All 57 Native MCP Tools

### Dataplane, Live Target Testing, Benchmarks & RFC Compliance (6 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_list_workers` | Discovers all 10 compiled C++17 workers (`cpu`, `afpacket`, `afxdp`, `dpdk`, `gpu`, `doca`, `l7`, `scenario`, `telco`, `defense`), daemons, and benchmarks |
| `samurai_list_profiles` | Lists built-in L4, L7, and 4G/5G carrier-telecom profiles |
| `samurai_run_benchmark` | Executes real live traffic against an authorized target server using any of the 10 workers (full L7/TLS/H2/QUIC, 4G/5G Telco CUPS/GTP-U/SCTP/Diameter/SIP-SRTP, GPU BAR1 P2P, IPFIX, and KPI gate controls) |
| `samurai_run_rfc_suite` | Runs live RFC 2544 / 3511 / 8219 compliance benchmarks against an authorized target (`target` + `live_dataplane: true` required) |
| `samurai_bench_tcp_flows` | Reproduces the 100k quick check or 1M active TCP flows (`605 B/flow`) internal dataplane scaling benchmark |
| `samurai_bench_l7_userspace` | Runs the Shared-Nothing HTTP/1.1 & HTTP/2 internal userspace benchmark (`CPS`, `RPS`, `P50/P95/P99`, `VmRSS`) |

### Distributed Cluster Discovery, Provisioning, Multi-Worker Jobs & Coordination (8 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_cluster_discover` | Queries `samurai_master` `:8089` (`/healthz`, `/v1/cluster/summary`, `/v1/cluster/workers`, `/v1/cluster/shards`, `/v1/cluster/events`, `/metrics`) |
| `samurai_cluster_status` | Alias for `samurai_cluster_discover` |
| `samurai_cluster_provision_node` | Adds new private/RFC1918 worker nodes via `POST /v1/cluster/provision` (SSH/zero-install bootstrap) |
| `samurai_cluster_run_job` | Dispatches and executes a real distributed multi-worker test via `samurai_master` across connected `samurai_slave` nodes (all 10 workers, shard strategies, 4G/5G telco pools, IPFIX, and distributed Closed-Loop AIMD/BinSearch/Mahoraga RL) |
| `samurai_cluster_reconfigure` | Coordinates live worker shards mid-flight via `POST /v1/shards/reconfigure` (RPS, concurrency, Mahoraga levers) |
| `samurai_cluster_abort` | Emergency cluster-wide job abort via `POST /v1/jobs/abort` |
| `samurai_cluster_plan_shards` | In-process multi-worker sharding (`equal`/`capability`/`region` + 5G telco `regional-bng`/`national-cgnat`) & `AutoscaleController` replica planning |
| `samurai_cluster_local_mesh` | Spins up, dynamically scales (`add`/`remove` slave nodes), inspects, or stops a loopback-only (`127.0.0.1`) `samurai_master` + N `samurai_slave` lab cluster |

### Closed-Loop Autopilot & Mahoraga RL Agent (5 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_autopilot_create` | Creates an `aimd`, `binsearch`, or `rl` session with SLO thresholds, optional SRLP `policy_path` (MLP/RL² GRU), `LeverShield`, and `RlExploreConfig` |
| `samurai_autopilot_step` | Runs `RlPolicy::ProposeFor()` (or external RL proposal) + `LeverShield::Govern()` + `ClosedLoopController::Step()` and returns the shielded 7-D action |
| `samurai_autopilot_run_window` | Executes one live safety-gated dataplane window at `current_setpoint_rps`, parses JSON telemetry, and advances the controller |
| `samurai_autopilot_status` | Inspects active sessions, setpoints, `best_good_rps`, `ban_pressure`, and `LeverShield` memory |
| `samurai_autopilot_reset` | Resets episode state (`ResetContext` + `LeverShield::Reset`) or deletes a session |

### Multi-Step Persona Scenario Engine (3 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_scenario_compile` | Parses, validates, and compiles Scenario JSON specs in-process via `samurai_scenario` |
| `samurai_scenario_run` | Validates in-process and runs a live multi-step persona scenario via `samurai_scenario_worker` (supports `duration_s` & `async: true`) |
| `samurai_scenario_evaluate_sla` | Evaluates Scenario SLA contracts in-process via `evaluate_sla_native()` |

### Service Discovery & Async Soak Job Management (3 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_discover_apis` | Fail-closed Docker container/port discovery, HTTP/OpenAPI probing, and Scenario JSON skeleton synthesis |
| `samurai_job_status` | Inspects status, elapsed time, and final telemetry/report of async soak jobs (`async: true`) |
| `samurai_job_list` | Lists and filters active and historical async soak jobs (`status`, `tool_name`, `limit`) |
| `samurai_job_stop` | Gracefully stops a running async soak job (`SIGTERM`/`SIGKILL`) and returns final captured state |

### SUT Observability, KPI Gates, Diagnostics, K8s, Telco & Audit (14 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_sut_probe` | Queries SUT Prometheus `/api/v1/query` instant metrics (`cpu_pct`, `p99_latency`, pool usage) |
| `samurai_sut_wait_healthy` | Polls an HTTP health endpoint and/or PromQL threshold until the SUT is healthy |
| `samurai_evaluate_kpi` | Evaluates native `KpiThresholds` against a `RunStats` object (`Pass/Fail`) |
| `samurai_compare_runs` | Compares baseline vs candidate runs across RPS, latency, errors, and wire loss |
| `samurai_ipfix_probe` | Builds/validates IPFIX v10 or NetFlow v9 template + flow packets via `samurai_telemetry` |
| `samurai_audit_verify` | Verifies tamper-evident SHA-256 chained RBAC audit logs (`RbacAuditLog::Verify`) |
| `samurai_safety_policy` | Inspects active fail-closed `SafetyConfig` boundaries and allowed workers/protocols |
| `samurai_host_capabilities` | Inspects NICs, RX/TX queues, HugePages, Linux capabilities (`CAP_NET_RAW`/`CAP_BPF`), `RLIMIT_NOFILE`, CUDA/RDMA |
| `samurai_doctor` | Runs native MCP doctor diagnostics on compiled binaries and client registrations |
| `samurai_net_preflight` | Dry-run safety validation, `ResolveCustomTcpEnv` route/MAC resolution, and TCP reachability check |
| `samurai_k8s_scale` | Reads or scales Kubernetes `Deployment`/`StatefulSet` replicas via `k8s_client` |
| `samurai_cluster_events` | Queries `samurai_master` `/v1/cluster/events` and `/metrics` |
| `samurai_telco_bench` | Strongly-typed 4G/5G Telco runner (`gtpu`, `pfcp`, `sctp`, `diameter`, `sip-rtp`) |
| `samurai_autopilot_explain` | Explains `ClosedLoopController` decisions, `LeverShield` interventions, and `ban_pressure` |
| `samurai_scenario_templates` | Generates ready-to-run Scenario JSON templates verified by `samurai_scenario_native` |

### Mahoraga RL Policies, Continual Memory & Novelty (4 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_rl_list_policies` | Lists `.srlp` models in `artifacts/rl/` and `$SAMURAI_RL_POLICY_DIR` with `MLP`/`RL^2 GRU` dimensions |
| `samurai_rl_memory_inspect` | Inspects or prunes `VariantMemory`, `BanMemory`, `NoveltyMemory`, and `AdapterMemory` JSON stores |
| `samurai_rl_policy_eval` | Runs sequential dry-run inference on an `.srlp` policy via `RlPolicy::ProposeFor()` |
| `samurai_autopilot_novelty_probe` | Inspects or probes an active session's `NoveltyDetector` (unexplained loss) and `OnlineAdapter` state |

### GPU/XDP Hardware Inspection & `samurai.conf` Tuning (4 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_gpu_inspect` | Inspects NVIDIA GPUs, PCIe BDFs/BAR1 sizes, `nvidia_peermem`/`vfio_pci`, and GPU/DOCA/DPDK readiness |
| `samurai_xdp_inspect` | Inspects AF_XDP/BPF, `xdp_prog.o`, NIC queues, capabilities, `GetLocalIp()`, and `GetGatewayMac()` |
| `samurai_config_inspect` | Inspects effective `samurai.conf` + `SAMURAI_*` env overrides with sensitive secrets masked |
| `samurai_config_generate` | Generates (and optionally saves) workload-tuned `samurai.conf` INI configs |

### Control-Plane Security, Auth, CURVE & HA (4 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_auth_jwt` | Mints or verifies scoped HS256 RBAC JWTs (`admin`/`operator`/`viewer`, `tenant_namespace`) |
| `samurai_curve_keygen` | Generates ZMQ CURVE Z85 keypairs or derives public keys from secret keys |
| `samurai_audit_query` | Verifies SHA-256 chain integrity and filters `RbacAuditLog` entries by role/action/tenant/verdict |
| `samurai_cluster_ha_status` | Inspects `static`, `file`-lease, or fail-closed `redis` HA leader election state |

### Target Fingerprinting, Scenario Diff/Save, Telemetry & Reporting (4 Tools)
| Tool | Purpose |
| :--- | :--- |
| `samurai_target_fingerprint` | Lightweight fail-closed HTTP/HTTPS & TLS/ALPN fingerprinting (WAF, rate-limit headers, recommendations) |
| `samurai_scenario_validate_save` | Validates and atomically saves Scenario JSON specs or diffs two scenarios (`flows`, `steps`, `load_model`) |
| `samurai_telemetry_metrics` | Parses Prometheus `/metrics` or `monitoring/textfile/*.prom` to JSON, or checks loopback UDP IPFIX/NetFlow |
| `samurai_report_generate` | Lists saved artifacts or renders Markdown/HTML/JSON executive reports from run comparisons |

---

## Dynamic Resource Templates (`resources/templates/list`)

| URI Template | Purpose |
| :--- | :--- |
| `samurai://skills/{slug}` | Load any portable skill playbook markdown by slug |
| `samurai://jobs/{job_id}` | Inspect live status and final telemetry of an async soak job |
| `samurai://autopilot/{session_id}` | Inspect live Autopilot / Mahoraga RL session state |
| `samurai://rl-policies/{name}` | Inspect `.srlp` policy architecture and dimensions |

---

## Portable Agent Skills (Exposed via MCP `resources/*` & `prompts/*`)

All 16 skills are served automatically over MCP (`samurai://skills/<name>`) and stored under `skills/`:

| Skill URI | File | Scope |
| :--- | :--- | :--- |
| `samurai://skills/samurai-netbench` | [`skills/samurai-netbench/SKILL.md`](../skills/samurai-netbench/SKILL.md) | Master benchmarking, RFC compliance & evidence boundaries |
| `samurai://skills/samurai-cluster-orchestrator` | [`skills/samurai-cluster-orchestrator/SKILL.md`](../skills/samurai-cluster-orchestrator/SKILL.md) | Service/node discovery, provisioning, sharding, scaling & live shard coordination |
| `samurai://skills/samurai-autopilot-rl` | [`skills/samurai-autopilot-rl/SKILL.md`](../skills/samurai-autopilot-rl/SKILL.md) | Closed-Loop AIMD/BinSearch/Mahoraga RL, SRLP policies & `LeverShield` |
| `samurai://skills/samurai-scenario-author` | [`skills/samurai-scenario-author/SKILL.md`](../skills/samurai-scenario-author/SKILL.md) | Multi-step Web/Mobile persona scenarios, token capture & SLA checks |
| `samurai://skills/samurai-hardware-dataplane` | [`skills/samurai-hardware-dataplane/SKILL.md`](../skills/samurai-hardware-dataplane/SKILL.md) | Complete 10-worker catalog (`cpu`, `afpacket`, `afxdp`, `dpdk`, `gpu`, `doca`, `l7`, `scenario`, `telco`, `defense`) |
| `samurai://skills/samurai-telco-carrier` | [`skills/samurai-telco-carrier/SKILL.md`](../skills/samurai-telco-carrier/SKILL.md) | 4G EPC / 5G UPF / CUPS, GTP-U, PFCP, SCTP, Diameter & SIP/RTP |
| `samurai://skills/samurai-sut-observability` | [`skills/samurai-sut-observability/SKILL.md`](../skills/samurai-sut-observability/SKILL.md) | Prometheus correlation, readiness waiting, KPI gates & run comparison |
| `samurai://skills/samurai-k8s-cloud-scale` | [`skills/samurai-k8s-cloud-scale/SKILL.md`](../skills/samurai-k8s-cloud-scale/SKILL.md) | Kubernetes Deployment/StatefulSet scaling & cluster events |
| `samurai://skills/samurai-preflight-diagnostics` | [`skills/samurai-preflight-diagnostics/SKILL.md`](../skills/samurai-preflight-diagnostics/SKILL.md) | Host NIC/HugePage/capability inspection, `doctor` & network preflight |
| `samurai://skills/samurai-telemetry-audit` | [`skills/samurai-telemetry-audit/SKILL.md`](../skills/samurai-telemetry-audit/SKILL.md) | IPFIX/NetFlow v9 probe, RBAC SHA-256 audit verification & safety policy |
| `samurai://skills/samurai-rl-continual-memory` | [`skills/samurai-rl-continual-memory/SKILL.md`](../skills/samurai-rl-continual-memory/SKILL.md) | Mahoraga `.srlp` policy catalog, RL² GRU dry-run, `OnlineAdapter` & `NoveltyDetector` memory |
| `samurai://skills/samurai-gpu-kernel-bypass` | [`skills/samurai-gpu-kernel-bypass/SKILL.md`](../skills/samurai-gpu-kernel-bypass/SKILL.md) | NVIDIA BAR1 P2P, AF_XDP/BPF, DPDK HugePages & BlueField DOCA preflight |
| `samurai://skills/samurai-waf-evasion-lab` | [`skills/samurai-waf-evasion-lab/SKILL.md`](../skills/samurai-waf-evasion-lab/SKILL.md) | Lightweight HTTP/TLS/ALPN/WAF fingerprinting paired with `LeverShield` & `NoveltyDetector` |
| `samurai://skills/samurai-config-tuning` | [`skills/samurai-config-tuning/SKILL.md`](../skills/samurai-config-tuning/SKILL.md) | `samurai.conf` + `SAMURAI_*` precedence audit & workload-tuned INI generation |
| `samurai://skills/samurai-cluster-security-ha` | [`skills/samurai-cluster-security-ha/SKILL.md`](../skills/samurai-cluster-security-ha/SKILL.md) | ZMQ CURVE keypairs, HS256 RBAC JWTs, `RbacAuditLog` queries & HA leadership |
| `samurai://skills/samurai-regression-reporting` | [`skills/samurai-regression-reporting/SKILL.md`](../skills/samurai-regression-reporting/SKILL.md) | Scenario diffing, Prometheus/textfile/IPFIX parsing, KPI gates & Markdown/HTML reports |
