# Go Network Monorepo (Workspace Example)

#### 다음 단계 제안 순서:

Makefile에 lint/test 타깃 추가
기본 테스트 추가(netutil, security 프리플라이트 조건부 스킵, pcap 헬퍼 인터페이스 테스트)
BGP withdraw/re-add 기능
MACsec netlink 구현
UDP echo
VXLAN 예제
README/docs 업데이트

Go 1.25 workspace showcasing layered networking examples split into modules with docs, packet capture helper, security preflight checks, and a minimal BGP demo.

#### ㅋㅋ

- `domain`: shared utilities (interface/IP helpers, pcap dumper, security preflight)
- `l2l3`: low-level L2/L3 examples (ARP, ICMP, IPsec XFRM, MACsec)
- `l4apps`: L4/L7 & control-plane apps (TCP/TLS echo, BGP demo)

## Workspace Layout
```
go.work
/domain
  go.mod
  netutil/
/l2l3
  go.mod
  cmd/arp
  cmd/icmp
  cmd/ipsec
  cmd/macsec
/l4apps
  go.mod
  cmd/tcp-echo-server
  cmd/tcp-echo-client
  cmd/tls-echo-server
  cmd/tls-echo-client
  cmd/bgp-demo
docs/
  ARP.md ICMP.md IPSEC.md MACSEC.md TLS.md BGP.md WORKSPACE.md
```

`go.work` links the modules so they can import `example.com/network/domain` locally without needing a remote version.

## Getting Started

1. Ensure Go 1.25 installed.
2. From repo root, tidy modules (optional):

```bash
go work sync
(cd domain && go mod tidy)
(cd l2l3 && go mod tidy)
(cd l4apps && go mod tidy)
```

## Build & Run Examples

### ARP (root or CAP_NET_RAW/ADMIN)
```bash
cd l2l3/cmd/arp
sudo go run . -dump -dump-count 5 eth0 192.168.0.10
```

### ICMP Raw
```bash
cd l2l3/cmd/icmp
sudo go run . 8.8.8.8
```

### IPsec Transport (run on both peers)
```bash
cd l2l3/cmd/ipsec
sudo go run . -check -local 198.51.100.1 -peer 198.51.100.2 -key-out 00112233445566778899aabbccddeeff1122 -key-in 0102030405060708090a0b0c0d0e0f101112
sudo go run . -local 198.51.100.1 -peer 198.51.100.2 -key-out 00112233445566778899aabbccddeeff1122 -key-in 0102030405060708090a0b0c0d0e0f101112
```

### MACsec
```bash
cd l2l3/cmd/macsec
sudo go run . -check -iface eth0 -peer-mac 02:11:22:33:44:55 -sak 00112233445566778899aabbccddeeff
sudo go run . -iface eth0 -peer-mac 02:11:22:33:44:55 -sak 00112233445566778899aabbccddeeff
```
Requires Linux (kernel macsec + iproute2). The `make macsec` target is parameterized via environment vars:
`MACSEC_IFACE`, `MACSEC_PEER`, `MACSEC_SAK`, optional `MACSEC_ADDR`.
On non-Linux hosts it will skip gracefully.

### TCP Echo
```bash
cd l4apps/cmd/tcp-echo-server && go run .
# new terminal
cd l4apps/cmd/tcp-echo-client && go run . 127.0.0.1:9000
```

### TLS Echo
```bash
cd l4apps/cmd/tls-echo-server && go run .
# new terminal
cd l4apps/cmd/tls-echo-client && go run . 127.0.0.1:9443
```

### BGP Demo (needs peer 192.0.2.2 AS 65060)
```bash
cd l4apps/cmd/bgp-demo
go run . -local 192.0.2.1 -peer 192.0.2.2 -local-as 65050 -peer-as 65060 -prefix 203.0.113.0/24
```
The demo brings up a session and advertises the prefix; gRPC exposure & streaming monitor were removed (API change). TODO: reintroduce external monitor via standalone gRPC server using latest gobgp API.

## Adding New Shared Code
Add functions under `domain/` (e.g., `domain/netutil`) then import: 
```go
import "example.com/network/domain/netutil"
```
Because of the workspace, local edits are immediately visible to dependents.

## Docs
See `docs/` for conceptual explanations: ARP, ICMP, IPsec, MACsec, TLS, BGP, workspace strategy.

## Notes
- Run preflight with `-check` before privileged operations (IPsec/MACsec) to confirm capabilities/modules.
- Packet dump helper: enable `-dump` on ARP/ICMP to get minimal per-packet summaries without separate tcpdump.
- To release versions later, remove `replace` directives and tag a VCS repo.


