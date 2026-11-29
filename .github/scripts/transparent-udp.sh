#!/usr/bin/env bash
set -euo pipefail
bin=$(realpath "$1")
dir=$(mktemp -d)
cd "$dir"
cleanup() {
 for ns in ta tb tu; do
   ip netns pids "$ns" 2>/dev/null | xargs -r kill || true
 done
 for ns in ta tb tu; do ip netns del "$ns" || true; done
 rm -rf "$dir"
}
trap cleanup EXIT
for ns in ta tb tu; do ip netns add "$ns"; ip -n "$ns" link set lo up; done
link() {
 ip -n "$1" link add name "$2" type veth peer name "$4" netns "$3"
 ip -n "$1" addr add "$5/24" dev "$2"
 ip -n "$3" addr add "$6/24" dev "$4"
 ip -n "$1" link set dev "$2" up
 ip -n "$3" link set dev "$4" up
}
link ta public tu user 192.0.2.1 192.0.2.2
link ta tunab tb tunba 198.51.100.1 198.51.100.2
ip -n tb route add default via 198.51.100.1
cat > server.yaml <<'YAML'
listen: 198.51.100.1:8443
advertise: 198.51.100.1:8443
transport: tcpmux
ipv4_subnet: 10.77.0.0/30
carrier:
  type: tls
forwarders:
  - udp://192.0.2.1:500=198.51.100.2:500?transparent=1
  - udp://192.0.2.1:4500=198.51.100.2:4500?transparent=1
YAML
ip netns exec ta "$bin" run -c "$dir/server.yaml" > join.link 2>server.log &
for i in {1..80}; do test -s join.link && break; sleep .1; done
ip netns exec tb "$bin" join "$(head -1 join.link)" >client.out 2>client.log &
for i in {1..80}; do grep -q 'tunnel connected' client.log && break; sleep .1; done
grep -F "carriers=5" server.log
grep -F "carriers=5" client.log
if ! ip netns exec ta ping -c 2 -W 2 10.77.0.2 || ! ip netns exec tb ping -c 2 -W 2 10.77.0.1; then cat server.log client.log; exit 1; fi
ip netns exec tb python3 - <<'PYTEST' &
import socket
address = ("10.77.0.2", 9876)
with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
 tcp.bind(address)
 tcp.listen()
 tcp.settimeout(5)
 udp.bind(address)
 udp.settimeout(5)
 open("private.ready", "w").close()
 with tcp.accept()[0] as conn:
  conn.settimeout(5)
  conn.sendall(conn.recv(64))
 data, peer = udp.recvfrom(64)
 udp.sendto(data, peer)
PYTEST
private_backend=$!
for i in {1..40}; do test -f private.ready && break; sleep .1; done
ip netns exec ta python3 - <<'PYTEST'
import socket
address = ("10.77.0.2", 9876)
with socket.create_connection(address, 5) as tcp:
 tcp.sendall(b"x")
 assert tcp.recv(1) == b"x"
with socket.socket(type=socket.SOCK_DGRAM) as udp:
 udp.settimeout(5)
 udp.connect(address)
 udp.send(b"y")
 assert udp.recv(1) == b"y"
PYTEST
wait "$private_backend"
cat > echo.py <<'PY'
import socket,selectors
sel=selectors.DefaultSelector()
for port in [500,4500]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 s.bind(('198.51.100.2',port))
 sel.register(s,selectors.EVENT_READ)
open("backend.ready","w").close()
for _ in range(6):
 key,_=sel.select(10)[0]
 data,peer=key.fileobj.recvfrom(65535)
 key.fileobj.sendto(f"{peer[0]}:{peer[1]} ".encode()+data,peer)
PY
ip netns exec tb python3 echo.py &
for i in {1..40}; do test -f backend.ready && break; sleep .1; done
if ! ip netns exec tu python3 - <<'PY'
import socket
sockets=[]
for src in [10001,10002,10003]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 s.settimeout(4)
 s.bind(('192.0.2.2',src))
 sockets.append(s)
for port in [500,4500]:
 for s in sockets: s.sendto(b'hello',('192.0.2.1',port))
 for s in sockets:
  data,peer=s.recvfrom(65535)
  assert peer==('192.0.2.1',port) and data==f'192.0.2.2:{s.getsockname()[1]} hello'.encode()
PY
then cat server.log client.log; exit 1; fi

cat > gre.yaml <<'YAML'
transport: gre
gre_local: 198.51.100.1
gre_peer: 198.51.100.2
ipv4_subnet: 10.78.0.0/30
YAML
modprobe ip_gre
ip netns exec ta "$bin" run -c "$dir/gre.yaml" > gre.link 2>gre-server.log &
for i in {1..80}; do test -s gre.link && break; sleep .1; done
ip netns exec tb "$bin" join "$(head -1 gre.link)" >gre-client.out 2>gre-client.log &
for i in {1..80}; do grep -q 'private IPv4 ready' gre-client.log && break; sleep .1; done
if ! ip netns exec ta ping -c 2 -W 2 10.78.0.2 || ! ip netns exec tb ping -c 2 -W 2 10.78.0.1; then
 cat gre-server.log gre-client.log
 exit 1
fi
