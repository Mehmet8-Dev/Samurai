---
name: samurai-waf-evasion-lab
description: Fingerprint authorized web/API targets for WAF, CDN, TLS/ALPN, and rate-limit behavior, then drive adaptive L7/Scenario tests using LeverShield, NoveltyDetector, and Mahoraga request_mix levers.
---

# Samurai WAF & Rate-Limit Resilience Testing Skill

Use this skill to responsibly fingerprint an authorized L7 target before load testing, identify rate-limit and WAF reaction patterns, and configure Mahoraga RL + `LeverShield` + `NoveltyDetector` to measure defense behavior accurately.

## Core Tools

- **`samurai_target_fingerprint`**: Performs a fail-closed, low-impact HTTP/HTTPS probe (`/` + health paths) to detect `Server`, `Via`, `CF-Ray`, `Retry-After`, `X-RateLimit-*`, TLS version, ALPN (`h2` vs `http/1.1`), WAF signatures, and emits recommended `samurai_autopilot_create` settings.
- **`samurai_discover_apis`**: Enumerates OpenAPI/Swagger routes and synthesizes a Scenario Engine JSON skeleton.
- **`samurai_autopilot_create`** / **`samurai_autopilot_run_window`** / **`samurai_autopilot_novelty_probe`**: Runs adaptive closed-loop windows with `LeverShield` path-block substitution and `NoveltyDetector` silent-drop detection.

## Workflow

1. **Fingerprint First**: Call `samurai_target_fingerprint` on the authorized target (`allow_target` if external). Note ALPN (`h2` -> `http2`), WAF signals, and rate-limit headers.
2. **Select Strategy**: If WAF/rate-limit signals appear, create an Autopilot session with `strategy: "rl"`, `policy_path: "mahoraga-rl2.srlp"`, `lever_shield: true`, and `novelty: true`.
3. **Probe & Correlate**: Monitor `ban_pressure`, `lever_shield_best_success`, and `samurai_autopilot_novelty_probe` to distinguish hard WAF 403 path blocks from RPS rate limiting (429).
