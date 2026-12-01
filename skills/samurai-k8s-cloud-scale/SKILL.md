---
name: samurai-k8s-cloud-scale
description: Inspect and scale Kubernetes Deployments/StatefulSets alongside Samurai distributed worker clusters for cloud-native capacity testing and autoscaling verification.
---

# Samurai Kubernetes & Cloud-Native Scaling Skill

## Tools
- `samurai_k8s_scale`: Reads (`action: "get"`) or scales (`action: "scale"`, `replicas: N`) a Kubernetes `Deployment` or `StatefulSet` via in-cluster service-account or `api_override` (e.g. `http://127.0.0.1:8001` from `kubectl proxy`).
- `samurai_cluster_local_mesh` / `samurai_cluster_provision_node`: Scale Samurai's own `samurai_slave` load generators in parallel.
- `samurai_cluster_events`: Monitor `samurai_master` `/v1/cluster/events` and `/metrics` for worker disconnects or shard rebalancing.

## Safety
- `api_override` is fail-closed validated via `ResolveMcpTarget`; authorize private/cluster-proxy hosts via `allow_target` if outside RFC1918/loopback.
