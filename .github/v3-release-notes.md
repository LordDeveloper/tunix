Tunix v3 replaces the v2 transports with one authenticated, encrypted TCP transport. It supports private IPv4 over Linux TUN, the existing TCP and UDP forwarding rules, and transparent forwarding for UDP 500/4500.

Upgrade both ends together. Stop the v2 client, update both hosts, restart the server, and join with a newly generated link. v3 beta join links remain compatible. GRE configurations require migration.

For private IPv4, provide /dev/net/tun and CAP_NET_ADMIN on both hosts. Two carriers serve small ICMP echo and DNS packets with receive-side deduplication. Linux integration tests cover bidirectional ping, TCP and UDP over TUN, and transparent forwarding with distinct source ports. Real-world IPsec negotiation, PPP address assignment and latency under production load remain deployment checks.
