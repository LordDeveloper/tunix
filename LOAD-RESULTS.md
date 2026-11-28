# Loopback load results

Measured 29 November 2026. Reproduce with:

```sh
TUNIX_LOAD=1 go test -count=1 -run '^TestLoad$' -v -timeout 120s ./internal/tunnel
```

The Linux 6.18.57 amd64 runner used Go 1.25.7 on an Intel Xeon Platinum 8573C. The process saw three CPUs, with a two-CPU cgroup quota and `GOMAXPROCS=2`. The memory limit was 8 GiB. All components ran on 127.0.0.1 in the same test process. Tunix used pinned TLS 1.3, a 250 ms control heartbeat and 10-second UDP idle expiry. Other tunix settings used their defaults. The direct TCP baseline was a plain Go TCP forwarder with half-close.

Each three-second measurement used four sustained bulk uploads and 16 concurrent workers making repeated 64-byte half-close request/reply connections. The throughput columns measure aggregate bulk bytes received at the backend. Latency includes connecting, sending the request, and reading the reply.

| Mode | Trial | Bulk MiB/s | Small requests | Failed small | Failed bulk | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Direct | 1 | 2093.4 | 3388 | 0 | 0 | 13.92 | 29.50 | 44.31 |
| Direct | 2 | 2247.0 | 3602 | 0 | 0 | 13.26 | 27.93 | 39.03 |
| Direct | 3 | 2109.8 | 3193 | 0 | 0 | 14.90 | 28.32 | 40.59 |
| tcp | 1 | 996.8 | 723 | 0 | 0 | 64.46 | 116.06 | 132.82 |
| tcp | 2 | 1072.5 | 791 | 0 | 0 | 60.22 | 105.25 | 118.54 |
| tcp | 3 | 1035.3 | 745 | 0 | 0 | 64.19 | 107.82 | 122.23 |
| tcpmux | 1 | 453.4 | 11654 | 0 | 0 | 3.98 | 6.36 | 7.91 |
| tcpmux | 2 | 467.2 | 11945 | 0 | 0 | 3.89 | 6.19 | 7.48 |
| tcpmux | 3 | 317.7 | 8031 | 0 | 0 | 4.70 | 14.06 | 18.38 |

UDP ran separately after TCP load. Each trial sent 1,000 numbered 64-byte probes at about 1,000/s, then waited up to 500 ms for remaining replies. The direct UDP baseline sent probes to the backend socket.

| Mode | Sent across three trials | Unique replies | Missing |
| --- | ---: | ---: | ---: |
| Direct UDP | 3000 | 3000 | 0 |
| tcp | 3000 | 3000 | 0 |
| tcpmux | 3000 | 3000 | 0 |

On this workload, `tcpmux` shortened small-request latency while transferring fewer bulk bytes per second than `tcp`. The two-CPU quota, fixed trial order, TCP offloads, process scheduling and short test windows can influence these numbers. These runs measured local TLS only. WSS, WAN RTT, injected retransmission, filtering and proxy behavior under load were outside the measurement. UDP results cover a paced loopback echo workload.
