---
name: samurai-preflight-diagnostics
description: Verify host NICs, RX/TX queues, HugePages, Linux capabilities (CAP_NET_RAW/CAP_BPF), RLIMIT_NOFILE, AF_XDP/DPDK/CUDA readiness, and target reachability before running high-rate traffic.
---

# Samurai Preflight & Hardware Diagnostics Skill

## Pre-Flight Checklist
1. **`samurai_doctor`**: Check compiled worker binaries (`samurai_cpu_worker`, `samurai_afxdp_worker`, `samurai_l7_worker`, etc.) and MCP client registration.
2. **`samurai_host_capabilities`**: Inspect `/sys/class/net/*` link state/speed/queues, `HugePages_Total/Free`, `CapEff` (`cap_net_raw`, `cap_net_admin`, `cap_bpf`), `RLIMIT_NOFILE`, and CUDA/RDMA/VFIO device presence.
3. **`samurai_safety_policy`**: Inspect active `allow_targets`, `deny_targets`, `max_packet_count`, and `max_timeout_s`.
4. **`samurai_net_preflight`**: Dry-run `ResolveMcpTarget`, `ResolveCustomTcpEnv` (route, interface, src/dst MAC, AF_XDP mode), and non-blocking TCP port reachability for `target:port` before launching load.
