---
name: samurai-telemetry-audit
description: Validate IPFIX (v10) and NetFlow v9 flow telemetry export, verify tamper-evident SHA-256 RBAC audit chains, and enforce fail-closed target safety policies.
---

# Samurai Telemetry & Tamper-Evident Audit Skill

## Capabilities
- **`samurai_ipfix_probe`**: Uses `samurai::telemetry::IpfixExporter` to build and validate IPFIX (v10, port 4739) or NetFlow v9 (port 2055) template + flow record packets, and optionally transmit a test UDP packet to an authorized collector (`send_udp: true`).
- **`samurai_audit_verify`**: Runs `samurai::control::RbacAuditLog::Verify(path)` over JSONL audit logs to confirm the SHA-256 `prev_hash` -> `entry_hash` chain has zero tampering or missing entries.
- **`samurai_safety_policy`**: Confirms `allow_public_target_flag_exposed == false` and lists active CIDR allow/deny rules.
