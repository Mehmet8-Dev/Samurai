---
name: samurai-gpu-kernel-bypass
description: Inspect NVIDIA GPU BAR1 P2P DMA, AF_XDP/XDP eBPF readiness, DPDK HugePages, Mellanox/DOCA GPUNetIO devices, and Linux route/ARP wire environments before launching high-rate kernel-bypass runs.
---

# Samurai GPU & Kernel-Bypass Readiness Skill

Use this skill before running `afpacket`, `afxdp`, `dpdk`, `gpu` (GeForce BAR1 P2P / persistent CUDA), or `doca` workers to verify hardware, drivers, permissions, and wire resolution.

## Core Tools

- **`samurai_gpu_inspect`**: Inspects `/proc/driver/nvidia/version`, NVIDIA GPUs, PCIe BDFs and BAR1 resource sizes for NVIDIA (`0x10de`) & Mellanox (`0x15b3`), `nvidia_peermem` / `vfio_pci` kernel modules, `libgpu_packet_cuda.so`, and compiled `samurai_gpu_worker` / `samurai_doca_worker` / `samurai_dpdk_worker` binaries.
- **`samurai_xdp_inspect`**: Inspects `/sys/fs/bpf`, `xdp_prog.o`, `xdp_sender.so`, NIC RX/TX queues, Linux capabilities (`cap_net_admin`, `cap_net_raw`, `cap_bpf`), `GetLocalIp()`, `GetGatewayMac()`, and `ResolveCustomTcpEnv` for `af_xdp` / `custom_tcp`.
- **`samurai_host_capabilities`** & **`samurai_net_preflight`**: Inspect HugePages, `RLIMIT_NOFILE`, and run fail-closed TCP reachability + wire dry-run checks.

## Preflight Checklist

1. Run `samurai_gpu_inspect` when targeting `gpu` (`gpu_bar1_p2p: true`, `gpu_persistent: true`) or `doca` / `dpdk` workers.
2. Run `samurai_xdp_inspect` with `target` and `port` when using `afxdp` or `custom_tcp` (`xdp_mode`: `skb`/`copy` vs `native`/`zerocopy`).
3. If `cap_net_raw` or `cap_bpf` is false, fall back to `cpu` or `l7` kernel-socket transport or elevate container/binary capabilities.
