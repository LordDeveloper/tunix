Experimental Linux preview for amd64 and arm64. Install separately from existing production services.

- One encrypted TCP transport with automatic shared-key peer authentication.
- Private IPv4 over Linux TUN when ipv4_subnet is configured.
- Two independent carriers for small ICMP echo and DNS packets, with receive-side deduplication and fallback to the earlier carrier layout.
- Existing TCP and UDP port forwarding syntax, PROXY protocol and transparent UDP forwarding retained.
- Automated Linux tests verify bidirectional ping, TCP and UDP over TUN, and transparent round trips on UDP 500 and 4500 with distinct source ports.

Generate new join links and run this version on both peers. Real L2TP/IPsec negotiation, PPP address assignment and production-path latency under load are pending.
