---
name: samurai-sut-observability
description: Correlate Samurai load runs with System-Under-Test Prometheus metrics, wait for SUT readiness, evaluate native KPI gates, and detect regressions between baseline and candidate runs.
---

# Samurai SUT Observability, KPI Gate & Regression Skill

## Recommended Workflow
1. **Wait for Healthy SUT**: Before starting a benchmark, call `samurai_sut_wait_healthy` with `health_url` (and optional `prometheus_url` + `promql` threshold).
2. **Correlate Live Load**:
   - Use `samurai_sut_probe` to query PromQL instant metrics (`cpu_pct`, `db_pool_used`, `latency_p99_ms`) during a soak.
   - Or pass `sut_prometheus_url` + `latency_p99_query` directly to `samurai_autopilot_run_window` so `ClosedLoopController` optimizes RPS against the **target's real p99 latency**.
3. **Evaluate KPI Gate**: Pass the run's `stats` and `thresholds` (`min_rate_accuracy_pct`, `max_wire_loss_pct`, `max_errors`, `min_sent`, `min_tls_handshakes`, `min_zc_tx_bytes`) to `samurai_evaluate_kpi`.
4. **Compare Runs**: Call `samurai_compare_runs` with `baseline` and `candidate` reports to quantify RPS, latency, and error deltas and flag regressions > 5%.
