---
name: samurai-regression-reporting
description: Execute end-to-end performance regression gates, diff Scenario specs, scrape Prometheus/textfile/IPFIX telemetry, evaluate KPI thresholds, and render Markdown/HTML/JSON executive reports.
---

# Samurai Regression Gate & Executive Reporting Skill

Use this skill for CI/CD release gates, A/B candidate-vs-baseline verification, Scenario spec diffing, and generating shareable Markdown/HTML/JSON reports.

## Core Tools

- **`samurai_scenario_validate_save`**: Validate and save Scenario JSON specs (`action: "save"`) or compare two scenarios (`action: "diff"`) across flows, steps, and `load_model`.
- **`samurai_telemetry_metrics`**: Scrape structured Prometheus metrics from `samurai_master` (`source: "master"`), read Node Exporter `monitoring/textfile/*.prom` (`source: "textfile"`), or verify loopback UDP IPFIX/NetFlow v9 reception (`source: "ipfix_listen"`).
- **`samurai_evaluate_kpi`** & **`samurai_compare_runs`**: Enforce `KpiThresholds` and detect regressions (>5% latency increase or >5% RPS drop).
- **`samurai_report_generate`**: List saved artifacts (`action: "list_artifacts"`) or render Markdown, HTML, or JSON executive reports from `run_report`, `candidate`/`baseline`, or `artifact_path` (with optional `output_path`).

## End-to-End CI Gate Flow

1. Wait for SUT readiness (`samurai_sut_wait_healthy`).
2. Run benchmark (`samurai_run_benchmark`, `samurai_scenario_run`, or `samurai_run_rfc_suite`).
3. Verify KPI thresholds (`samurai_evaluate_kpi`) and compare against baseline (`samurai_compare_runs`).
4. Produce the final artifact with `samurai_report_generate` (`format: "markdown"` or `"html"`).
