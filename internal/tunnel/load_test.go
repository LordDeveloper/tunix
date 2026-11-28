package tunnel

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const loadSmallWorkers = 16
const loadBulkWorkers = 4
const loadDuration = 3 * time.Second
const loadTrials = 3

func directForward(t *testing.T, target string) string {
	t.Helper()
	return tcpBackend(t, func(in *net.TCPConn) {
		out, err := net.DialTimeout("tcp", target, time.Second)
		if err != nil {
			return
		}
		defer out.Close()
		outbound := out.(*net.TCPConn)
		var wg sync.WaitGroup
		wg.Go(func() { io.Copy(outbound, in); outbound.CloseWrite() })
		io.Copy(in, outbound)
		in.CloseWrite()
		wg.Wait()
	})
}
func portOf(a string) string {
	_, p, _ := net.SplitHostPort(a)
	return p
}

func TestLoad(t *testing.T) {
	if os.Getenv("TUNIX_LOAD") != "1" {
		t.Skip("set TUNIX_LOAD=1 to run the loopback load test")
	}
	fmt.Printf("environment go=%s os=%s arch=%s cpus=%d gomaxprocs=%d duration=%s small_workers=%d bulk_workers=%d\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.GOMAXPROCS(0), loadDuration, loadSmallWorkers, loadBulkWorkers)
	fmt.Println("tcp,mode,trial,bulk_MiB_per_sec,small_ok,failed_small,failed_bulk,p50_ms,p95_ms,p99_ms")
	for trial := 1; trial <= loadTrials; trial++ {
		for _, mode := range []string{"direct", "tcp", "tcpmux"} {
			t.Run(fmt.Sprintf("%d/%s", trial, mode), func(t *testing.T) {
				small := tcpBackend(t, func(c *net.TCPConn) {
					var req [64]byte
					if _, err := io.ReadFull(c, req[:]); err != nil {
						return
					}
					if _, err := c.Read(make([]byte, 1)); err == io.EOF {
						c.Write(req[:])
					}
				})
				activeBulk := make(chan struct{}, loadBulkWorkers)
				var received atomic.Uint64
				bulk := tcpBackend(t, func(c *net.TCPConn) {
					buf := make([]byte, 64*1024)
					started := false
					for {
						n, err := c.Read(buf)
						received.Add(uint64(n))
						if n != 0 && !started {
							started = true
							activeBulk <- struct{}{}
						}
						if err != nil {
							return
						}
					}
				})
				udp := udpBackend(t, 'U')
				var smallPort, bulkPort, udpPort string
				if mode == "direct" {
					smallPort, bulkPort, udpPort = portOf(directForward(t, small)), portOf(directForward(t, bulk)), portOf(udp)
				} else {
					smallPort, bulkPort, udpPort = freePort(t), freePort(t), freePort(t)
					cfg := fixture(t, mode, "tls", "tcp://"+smallPort+"="+small, "tcp://"+bulkPort+"="+bulk, "udp://"+udpPort+"="+udp)
					cfg.Keepalive = 250 * time.Millisecond
					cfg.UDPIdle = 10 * time.Second
					startClient(t, startFixture(t, cfg))
				}
				endBulk := make(chan struct{})
				var wg sync.WaitGroup
				var stopOnce sync.Once
				stopBulk := func() { stopOnce.Do(func() { close(endBulk) }); wg.Wait() }
				defer stopBulk()
				var bulkFailed atomic.Uint64
				for range loadBulkWorkers {
					wg.Go(func() {
						c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", bulkPort), time.Second)
						if err != nil {
							bulkFailed.Add(1)
							return
						}
						defer c.Close()
						chunk := make([]byte, 64*1024)
						for {
							select {
							case <-endBulk:
								return
							default:
							}
							c.SetWriteDeadline(time.Now().Add(2 * time.Second))
							if err := writeAll(c, chunk); err != nil {
								bulkFailed.Add(1)
								return
							}
						}
					})
				}
				for range loadBulkWorkers {
					select {
					case <-activeBulk:
					case <-time.After(3 * time.Second):
						t.Fatal("bulk flows did not start")
					}
				}
				start := time.Now()
				until := start.Add(loadDuration)
				before := received.Load()
				var smallWG sync.WaitGroup
				latencies := make([][]time.Duration, loadSmallWorkers)
				var smallFailed atomic.Uint64
				for i := range loadSmallWorkers {
					smallWG.Go(func() {
						payload := bytes.Repeat([]byte{byte(i)}, 64)
						for time.Now().Before(until) {
							began := time.Now()
							b, _, err := request(smallPort, payload)
							if err != nil || !bytes.Equal(b, payload) {
								smallFailed.Add(1)
								continue
							}
							latencies[i] = append(latencies[i], time.Since(began))
						}
					})
				}
				time.Sleep(time.Until(until))
				transferred := received.Load() - before
				stopBulk()
				smallWG.Wait()
				var samples []time.Duration
				for _, worker := range latencies {
					samples = append(samples, worker...)
				}
				if len(samples) == 0 {
					t.Fatal("no successful small requests")
				}
				sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
				pct := func(n int) float64 { return float64(samples[(len(samples)*n+99)/100-1]) / float64(time.Millisecond) }
				fmt.Printf("tcp,%s,%d,%.1f,%d,%d,%d,%.2f,%.2f,%.2f\n", mode, trial, float64(transferred)/(1<<20)/loadDuration.Seconds(), len(samples), smallFailed.Load(), bulkFailed.Load(), pct(50), pct(95), pct(99))
				sent, got := loadUDP(t, udpPort)
				fmt.Printf("udp,%s,%d,%d,%d,%d\n", mode, trial, sent, got, sent-got)
			})
		}
	}
}

func loadUDP(t *testing.T, port string) (int, int) {
	t.Helper()
	const total = 1000
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	seen := make(map[string]bool)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [65]byte
		for {
			n, err := c.Read(b[:])
			if err != nil {
				return
			}
			if n == 65 && b[0] == 'U' {
				seen[string(b[1:])] = true
			}
		}
	}()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for n := range total {
		<-tick.C
		request := fmt.Sprintf("%08d%s", n, strings.Repeat(".", 56))
		if err := writeAll(c, []byte(request)); err != nil {
			t.Fatal(err)
		}
	}
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	<-done
	return total, len(seen)
}
