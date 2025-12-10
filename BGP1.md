좋아요. 바로 써먹을 수 있는 “BGP 실전 코드/설정” 모음집을 드릴게요. FRR(리눅스), ExaBGP(동적 광고), Go(gobgp 라이브러리), Containerlab(로컬 랩), Cisco IOS, Junos까지 최소 실행 예제로 묶었습니다. 필요한 부분만 골라 쓰시면 됩니다.

---

# 1) FRR(FRRouting) eBGP 최소 구성 (r1 ↔ r2)

## r1: `/etc/frr/frr.conf`

```conf
frr defaults traditional
hostname r1
service integrated-vtysh-config
!
interface eth1
 ip address 10.0.0.1/30
!
router bgp 65001
 bgp router-id 1.1.1.1
 neighbor 10.0.0.2 remote-as 65002
 neighbor 10.0.0.2 description r2-ebgp
 timers bgp 3 9
 !
 address-family ipv4 unicast
  network 10.1.1.0/24
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.2 soft-reconfiguration inbound
  neighbor 10.0.0.2 route-map RM-OUT out
  neighbor 10.0.0.2 route-map RM-IN  in
 exit-address-family
!
ip prefix-list PL-OUT seq 5 permit 10.1.1.0/24
route-map RM-OUT permit 10
 match ip address prefix-list PL-OUT
 set community 65001:100 additive
!
route-map RM-OUT deny 100
!
route-map RM-IN permit 10
 set local-preference 200
!
line vty
```

## r2: `/etc/frr/frr.conf`

```conf
frr defaults traditional
hostname r2
service integrated-vtysh-config
!
interface eth1
 ip address 10.0.0.2/30
!
router bgp 65002
 bgp router-id 2.2.2.2
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 description r1-ebgp
 !
 address-family ipv4 unicast
  network 10.2.2.0/24
  neighbor 10.0.0.1 activate
 exit-address-family
!
line vty
```

### 빠른 확인

```bash
# 두 노드에서
vtysh -c 'show ip bgp summary'
vtysh -c 'show ip bgp'
```

---

# 2) FRR iBGP + Route Reflector(선택)

RR: `router-id 10.0.0.10`, 두 클라이언트 192.168.1.2/3

```conf
router bgp 65001
 bgp router-id 10.0.0.10
 bgp cluster-id 0.0.0.10
 neighbor 192.168.1.2 remote-as 65001
 neighbor 192.168.1.3 remote-as 65001
 neighbor 192.168.1.2 route-reflector-client
 neighbor 192.168.1.3 route-reflector-client
 address-family ipv4 unicast
  neighbor 192.168.1.2 activate
  neighbor 192.168.1.3 activate
 exit-address-family
```

---

# 3) ExaBGP로 “동적 라우트 광고/회수” (Python 프로세스 연동)

## `exabgp.conf`

```conf
neighbor 203.0.113.2 {
  router-id 203.0.113.1;
  local-address 203.0.113.1;
  local-as 65010;
  peer-as 65020;
  hold-time 90;

  api {
    processes [ announce ];
  }
}

process announce {
  run /usr/bin/python3 /etc/exabgp/producer.py;
  encoder text;
}
```

## `/etc/exabgp/producer.py`

```python
#!/usr/bin/env python3
import sys, time

def say(msg: str):
    print(msg)
    sys.stdout.flush()

# BGP 세션 올라올 시간 살짝 대기
time.sleep(2)

# 광고
say("announce route 198.51.100.0/24 next-hop 203.0.113.1 community [65010:100]")

# 60초 뒤 회수
time.sleep(60)
say("withdraw route 198.51.100.0/24 next-hop 203.0.113.1")
```

### 실행

```bash
exabgp /etc/exabgp/exabgp.conf
```

---

# 4) Go(gobgp) 라이브러리로 BGP 피어 + 경로 광고

`go.mod`

```mod
module bgp-demo
go 1.22
require github.com/osrg/gobgp/v3 v3.17.0
```

`main.go`

```go
package main

import (
	"context"
	"log"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/server"
	"google.golang.org/protobuf/types/known/anypb"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	s := gobgp.NewBgpServer()
	go s.Serve()
	ctx := context.Background()

	// 1) 로컬 BGP 시작
	must(s.StartBgp(ctx, &api.StartBgpRequest{
		Global: &api.Global{
			Asn:      65050,
			RouterId: "10.255.255.1",
		},
	}))

	// 2) eBGP 피어 추가 (192.0.2.1 ↔ 192.0.2.2)
	must(s.AddPeer(ctx, &api.AddPeerRequest{
		Peer: &api.Peer{
			Conf: &api.PeerConf{
				NeighborAddress: "192.0.2.2",
				PeerAsn:         65060,
			},
			Transport: &api.Transport{
				LocalAddress: "192.0.2.1",
			},
		},
	}))

	time.Sleep(2 * time.Second) // 세션 형성 대기

	// 3) 라우트 광고 (203.0.113.0/24)
	nlri, _ := anypb.New(&api.IPAddressPrefix{
		Prefix:    "203.0.113.0",
		PrefixLen: 24,
	})
	nh, _ := anypb.New(&api.NextHopAttribute{NextHop: "192.0.2.1"})
	origin, _ := anypb.New(&api.OriginAttribute{Origin: 0}) // IGP

	path := &api.Path{
		Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST},
		Nlri:   nlri,
		Pattrs: []*anypb.Any{nh, origin},
	}

	_, err := s.AddPath(ctx, &api.AddPathRequest{
		TableType: api.TableType_GLOBAL,
		Path:      path,
	})
	must(err)

	log.Println("Advertised 203.0.113.0/24 to 192.0.2.2")

	// 종료 방지
	select {}
}
```

### 빌드/실행

```bash
go mod tidy
go run main.go
```

---

# 5) Containerlab로 2노드 FRR eBGP 랩

`topology.clab.yml`

```yaml
name: bgp-lab
topology:
  nodes:
    r1:
      kind: linux
      image: frrouting/frr:v9.1.0
      binds:
        - ./r1/frr.conf:/etc/frr/frr.conf
    r2:
      kind: linux
      image: frrouting/frr:v9.1.0
      binds:
        - ./r2/frr.conf:/etc/frr/frr.conf
  links:
    - endpoints: ["r1:eth1","r2:eth1"]
```

`./r1/frr.conf`/`./r2/frr.conf`는 1)에서 제공한 것 사용.

### 실행/확인

```bash
containerlab deploy -t topology.clab.yml
docker exec -it clab-bgp-lab-r1 vtysh -c 'show ip bgp summary'
docker exec -it clab-bgp-lab-r2 vtysh -c 'show ip bgp'
containerlab destroy -t topology.clab.yml
```

> 참고: FRR 컨테이너에서 `zebra/bgpd`가 뜨도록 `frr.conf`만 바인드해도 충분합니다. 호스트 커널에선 `net.ipv4.ip_forward=1` 설정 권장.

---

# 6) Cisco IOS eBGP 최소 구성

```ios
! r1 (AS 65001)
interface Gig0/0
 ip address 10.0.0.1 255.255.255.252
 no shut
!
router bgp 65001
 bgp log-neighbor-changes
 neighbor 10.0.0.2 remote-as 65002
 !
 address-family ipv4
  network 10.1.1.0 mask 255.255.255.0
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.2 send-community both
  neighbor 10.0.0.2 route-map RM-OUT out
 exit-address-family
!
ip prefix-list PL-OUT permit 10.1.1.0/24
route-map RM-OUT permit 10
 match ip address prefix-list PL-OUT
 set community 65001:100 additive
```

---

# 7) Junos eBGP 최소 구성

```junos
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
set routing-options router-id 1.1.1.1
set policy-options community C1 members 65001:100
set policy-options prefix-list PL-OUT 10.1.1.0/24
set policy-options policy-statement EXP-OUT term 1 from route-filter 10.1.1.0/24 exact
set policy-options policy-statement EXP-OUT term 1 then community add C1
set policy-options policy-statement EXP-OUT term 1 then accept
set policy-options policy-statement EXP-OUT term 100 then reject

set protocols bgp group EBGP type external
set protocols bgp group EBGP local-address 10.0.0.1
set protocols bgp group EBGP peer-as 65002
set protocols bgp group EBGP neighbor 10.0.0.2
set policy-options policy-statement IMPORT term 1 then local-preference 200
set protocols bgp group EBGP import IMPORT
set protocols bgp group EBGP export EXP-OUT
```

---

# 8) 실무 팁(짧게)

* **필터 먼저**: prefix-list/route-map(또는 policy-statement)로 광고/수신을 명확히 제한하세요.
* **Community 활용**: `no-export(65535:65281)`, 내부 정책 태깅, 트래픽 엔지니어링에 유용.
* **NEXT\_HOP/SYNCH**: iBGP에서는 `next-hop-self`와 IGP 동기화(O/H) 확인.
* **보안**: `neighbor ... password`(MD5), TTL security(Generalized TTL Security Mechanism), max-prefix.
* **신속성**: BFD 연동 시 장애 수렴 빨라집니다.
* **관측**: `show ip bgp`, `route-map`, RIB/FIB 일치 여부, `tcpdump port 179`로 핸드셰이크 확인.

---

원하시면 위 예제들 중 **당장 쓸 환경**(예: FRR만, ExaBGP만, Go만, Cisco/Junos만)으로 맞춰서 한 파일로 정리해 드릴게요. 어떤 장비/OS에서 돌릴지만 알려주시면 세부 튜닝까지 같이 넣어드리겠습니다.
