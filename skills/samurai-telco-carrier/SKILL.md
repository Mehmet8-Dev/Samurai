---
name: samurai-telco-carrier
description: Orchestrate 4G EPC / 5G UPF / CUPS, GTP-U (UDP/2152), PFCP, SCTP (S1-AP/NG-AP), Diameter, and SIP/RTP carrier-telecom load tests with TEID/subscriber sharding via Samurai's native Telco MCP tools.
---

# Samurai 4G/5G Telco & Carrier Dataplane Skill

Use `samurai_telco_bench` (single-node) or `samurai_cluster_run_job` + `samurai_cluster_plan_shards` (multi-worker `regional-bng` / `national-cgnat` sharding) for carrier-telecom testing.

## Protocols & Default Ports
- **GTP-U (`gtpu`, UDP/2152)**: Parallel TEID sweep (`teid_start`, `teid_count`), QinQ VLAN (`gtpu_vlan`), and inner protocol (`udp|tcp|icmp`).
- **PFCP (`pfcp`, UDP/8805)**: 5G/4G CUPS session establishment/modification.
- **SCTP (`sctp`, 38412)**: 4G S1-AP / 5G NG-AP signaling with `sctp_rate`.
- **Diameter (`diameter`, TCP/SCTP 3868)**: HSS/PCRF/SMF CCR/CCA transactions (`diameter_rate`).
- **SIP/RTP (`sip-rtp`, 5060)**: VoIP/IMS call setup and media (`sip_rate`).

## Subscriber & Pool Sharding
- Set `telco_subscribers`, `telco_subscriber_start`, `telco_cps`, `telco_base_ip`, and `telco_gateway_ip`.
- Use `samurai_cluster_plan_shards` with `strategy: "regional-bng"` or `"national-cgnat"` to split subscriber ranges cleanly across `samurai_slave` nodes without TEID/IP collisions.
