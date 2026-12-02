---
name: samurai-rl-continual-memory
description: Select Mahoraga SRLP policies (Feedforward MLP vs RL^2 GRU), run dry-run policy evaluation, and manage cross-run OnlineAdapter, NoveltyDetector, VariantMemory, and BanMemory persistence stores via MCP.
---

# Samurai Mahoraga RL & Continual Memory Skill

Use this skill to catalog `.srlp` RL models, simulate policy inference before live runs, detect unmodeled defense regimes (`NoveltyDetector`), enable serving-time ES fine-tuning with rollback protection (`OnlineAdapter`), and manage persistent per-target memory files (`VariantMemory`, `BanMemory`, `NoveltyMemory`, `AdapterMemory`).

## Core Tools

- **`samurai_rl_list_policies`**: Discover `.srlp` weights in `artifacts/rl/` and `$SAMURAI_RL_POLICY_DIR`, reporting `architecture` (`mlp` vs `rl2_gru`), `state_dim`, `hidden_dim`, `action_dim`, and `action_fields`.
- **`samurai_rl_policy_eval`**: Dry-run any `.srlp` policy over a sequence of `windows` to verify `RL^2 GRU` hidden-state adaptation and `kActionFields` outputs before executing live traffic.
- **`samurai_rl_memory_inspect`**: Read or prune (`action: "delete_key"`) target entries (`host:port`) across `variant_memory_path`, `ban_memory_path`, `novelty_memory_path`, and `adapter_memory_path`.
- **`samurai_autopilot_novelty_probe`**: Inspect or probe a session's `NoveltyDetector` (unexplained loss score, open-vocabulary signatures like `silent-success-loss` / `under-explained:*`, graduated damping levers) and `OnlineAdapter` (weights, `frozen_baseline`, `rollbacks`).

## Recommended Workflow

1. **Discover & Evaluate Policy**: Call `samurai_rl_list_policies` to pick a model (e.g. `mahoraga-rl2.srlp` or `mahoraga-banaware.srlp`), then dry-run synthetic defense windows with `samurai_rl_policy_eval`.
2. **Warm-Start Autopilot**: Pass `memory_target_key` (e.g. `"127.0.0.1:8080"`) plus `variant_memory_path`, `ban_memory_path`, `novelty_memory_path`, and `adapter_memory_path` into `samurai_autopilot_create` with `novelty: true` and `online_adapt: true`.
3. **Monitor & Audit**: Use `samurai_autopilot_novelty_probe` and `samurai_rl_memory_inspect` to verify whether `LeverShield` or `NoveltyDetector` learned new target defenses across runs.
