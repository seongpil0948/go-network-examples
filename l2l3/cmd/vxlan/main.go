package main

/*
VXLAN (Virtual Extensible LAN) Stub
====================================
VXLAN은 L2 over L3 오버레이 네트워크 기술입니다.
물리적으로 떨어진 서버들을 같은 L2 네트워크에 있는 것처럼 연결합니다.

[VXLAN을 사용하는 이유]
1. VLAN 한계 극복: VLAN ID는 12비트(4096개), VNI는 24비트(1600만개)
2. 멀티테넌트 클라우드: 테넌트별 격리된 네트워크
3. 데이터센터 간 연결: L3 네트워크 위에서 L2 확장
4. 컨테이너 네트워킹: Kubernetes, Docker Swarm 등에서 사용

[VXLAN 패킷 구조]
외부 패킷 (Underlay):
+------------+----------+----------+---------+
| Outer ETH  | Outer IP | Outer UDP| VXLAN   |
| (L2)       | (L3)     | Dst:4789 | Header  |
+------------+----------+----------+---------+

VXLAN 헤더 (8바이트):
+-------+-------+------------------------+----------+
| Flags | Rsvd  | VNI (24비트)           | Reserved |
| (1B)  | (3B)  | VXLAN Network ID       | (1B)     |
+-------+-------+------------------------+----------+

내부 패킷 (Overlay):
+------------+----------+---------+
| Inner ETH  | Inner IP | Payload |
| (원본 L2)  | (원본 L3)| (Data)  |
+------------+----------+---------+

[전체 캡슐화]
+----------+----------+-----+--------+----------+----------+---------+
| Outer    | Outer    | UDP | VXLAN  | Inner    | Inner    | Payload |
| Ethernet | IP       |4789 | Header | Ethernet | IP       |         |
+----------+----------+-----+--------+----------+----------+---------+
      ↑                        ↑                      ↑
      |                        |                      +-- 원본 패킷
      |                        +-- VNI로 테넌트 구분
      +-- VTEP 간 통신용 (물리 네트워크)

[용어 정리]
- VNI (VXLAN Network Identifier): 24비트, 네트워크 세그먼트 식별
- VTEP (VXLAN Tunnel Endpoint): VXLAN 캡슐화/역캡슐화 수행 지점
- Underlay: 물리적 네트워크 (실제 라우팅 경로)
- Overlay: 가상 네트워크 (VXLAN으로 연결된 L2 네트워크)

실행: sudo go run . -vni 42 -dev vxlan0
확인: ip -d link show vxlan0 / bridge fdb show dev vxlan0
*/

import (
	"flag"
	"fmt"
	"log"
	"runtime"
)

func main() {
	// ═══════════════════════════════════════════════════════════════════════
	// 1. 플랫폼 체크 (Linux 전용)
	// ═══════════════════════════════════════════════════════════════════════
	// VXLAN 가상 인터페이스는 Linux 커널 기능
	if runtime.GOOS != "linux" {
		log.Println("vxlan demo skipped: requires Linux (netlink)")
		return
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 2. 명령줄 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	vni := flag.Int("vni", 42, "VXLAN Network Identifier") // VNI: 24비트 (0~16777215)
	dev := flag.String("dev", "vxlan0", "device name")     // 생성할 VXLAN 디바이스명
	flag.Parse()

	// ═══════════════════════════════════════════════════════════════════════
	// 3. TODO: Netlink API로 VXLAN 인터페이스 생성
	// ═══════════════════════════════════════════════════════════════════════
	// 구현 예정 코드:
	//
	// vxlanLink := &netlink.Vxlan{
	//     LinkAttrs: netlink.LinkAttrs{
	//         Name: *dev,
	//     },
	//     VxlanId:      *vni,                    // VNI 설정
	//     Port:         4789,                    // 표준 VXLAN UDP 포트
	//     Learning:     true,                    // MAC 학습 활성화
	//     L2miss:       true,                    // L2 미스 시 알림
	//     L3miss:       true,                    // L3 미스 시 알림
	//     VtepDevIndex: parentLink.Attrs().Index, // VTEP 바인딩할 인터페이스
	//     Group:        net.ParseIP("239.1.1.1"), // 멀티캐스트 그룹 (선택)
	// }
	//
	// netlink.LinkAdd(vxlanLink)
	// netlink.LinkSetUp(vxlanLink)
	//
	// FDB (Forwarding Database) 엔트리 추가:
	// netlink.NeighAdd(&netlink.Neigh{
	//     LinkIndex:    vxlanLink.Attrs().Index,
	//     IP:           net.ParseIP("192.168.1.100"),  // 원격 VTEP IP
	//     HardwareAddr: remoteMac,                     // 원격 VM MAC
	//     Family:       unix.AF_BRIDGE,
	//     Flags:        netlink.NTF_SELF,
	// })

	fmt.Printf("(stub) would create %s with VNI %d here\n", *dev, *vni)
}
