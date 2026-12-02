---
name: samurai-cluster-security-ha
description: Manage Samurai control-plane security and High Availability: HS256 JWT RBAC tokens, ZeroMQ CURVE Z85 keypairs, tamper-evident RbacAuditLog queries, and static/file-lease/Redis HA leadership status.
---

# Samurai Cluster Security & HA Operations Skill

Use this skill when securing `samurai_master` <-> `samurai_slave` ZMQ channels, issuing or verifying RBAC JWTs for the HTTP Management API (`:8089`), auditing RBAC logs, or checking HA leader election state.

## Core Tools

- **`samurai_auth_jwt`**: Encode (`role`: `admin` | `operator` | `viewer`, `tenant_namespace`, `ttl_s`) or verify/decode HS256 JWTs using `EncodeJwtHs256` / `DecodeJwtHs256`.
- **`samurai_curve_keygen`**: Generate fresh 40-char Z85 ZeroMQ CURVE `public_key` / `secret_key` pairs (`action: "generate"`) or derive public keys from an existing secret (`action: "derive_public"`).
- **`samurai_audit_query`**: Verify the SHA-256 hash chain of an `RbacAuditLog` JSONL file and filter entries by `role`, `action`, `tenant`, or `allowed`.
- **`samurai_cluster_ha_status`**: Inspect `static`, `file` (`/tmp/samurai_master.lease`), or fail-closed `redis` (`redis://host:port/db`) HA leader election state, owner, TTL, and `leader_epoch`.

## Operational Workflow

1. Generate a CURVE keypair (`samurai_curve_keygen`) before deploying non-loopback `samurai_master` / `samurai_slave` clusters.
2. Mint short-lived `viewer` or `operator` HS256 JWTs (`samurai_auth_jwt`) scoped to a `tenant_namespace` and pass as `auth_token` to `samurai_cluster_discover` / `samurai_cluster_reconfigure`.
3. Regularly inspect `RbacAuditLog` with `samurai_audit_query` to confirm `chain_valid: true` and review denied requests (`allowed: false`).
