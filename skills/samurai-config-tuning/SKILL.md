---
name: samurai-config-tuning
description: Inspect effective Samurai configuration precedence (SAMURAI_* env vs samurai.conf) and generate tuned INI configs for af_packet, af_xdp, dpdk, gpu_p2p, doca, telco, or l7 workloads.
---

# Samurai Configuration Inspection & Tuning Skill

Use this skill to audit how `samurai.conf` and `SAMURAI_*` environment variables resolve at runtime, and to generate clean, hardware-aligned INI configurations.

## Core Tools

- **`samurai_config_inspect`**: Resolves `$SAMURAI_CONFIG`, `./samurai.conf`, `~/.config/samurai/samurai.conf`, `/etc/samurai/samurai.conf`, or `config/samurai.conf.example`, maps each `[section].key` to its `SAMURAI_*` env var via `MapConfigKeyToEnv()`, shows whether process env overrides the file, and masks secrets.
- **`samurai_config_generate`**: Produces a tuned `samurai.conf` for a chosen `profile` (`balanced`, `af_packet`, `af_xdp`, `dpdk`, `gpu_p2p`, `doca`, `telco`, `l7`) with optional `iface`, `dpdk_port`, `dpdk_tx_queues`, `ipfix_enabled`, and fail-closed `ipfix_collector` validation. Optionally writes to a workspace/tmp `output_path` (`write: true`).

## Best Practices

- Always run `samurai_config_inspect` before a high-rate benchmark to confirm `SAMURAI_*` env overrides aren't masking intended `samurai.conf` settings.
- Use `samurai_host_capabilities` alongside `samurai_config_generate` to align `dpdk_tx_queues`, `hugepage_mode`, and `ring_target_mb` with host resources.
- Pass the generated file to `samurai_run_benchmark` or `samurai_scenario_run` via the `config` parameter.
