package main

/*
MACsec Netlink API Stub
=======================
이 파일은 'ip' 명령어 대신 netlink API를 직접 사용하는 MACsec 구현의 스텁입니다.

[현재 구현 (macsec/main.go)]
os/exec.Command("ip", "link", "add", ...) 방식으로 iproute2 명령어 호출
→ 간단하지만 외부 의존성 있음

[목표 구현 (이 파일)]
vishvananda/netlink 라이브러리를 사용하여 Netlink 소켓 직접 조작
→ 외부 의존성 없음, 더 빠르고 프로그래밍 친화적

[Netlink란?]
Linux 커널과 유저스페이스 간 통신을 위한 IPC 메커니즘
- AF_NETLINK 소켓 사용
- RTM_* 메시지로 라우팅/링크/주소 관리
- MACsec은 GENL (Generic Netlink) 패밀리로 제어

[관련 Netlink 패밀리]
- RTNETLINK: 라우팅, 네트워크 인터페이스 관리
- NETFILTER: 방화벽 규칙
- XFRM: IPsec SA/Policy
- MACsec: IEEE 802.1AE 설정

TODO: vishvananda/netlink의 LinkAdd()와 MACsec 관련 API로 구현
참고: https://github.com/vishvananda/netlink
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
	// Netlink는 Linux 커널 전용 인터페이스
	if runtime.GOOS != "linux" {
		log.Println("macsec-netlink demo skipped: requires Linux (netlink)")
		return
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 2. 명령줄 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	iface := flag.String("iface", "eth0", "underlying interface") // 물리 인터페이스
	dev := flag.String("dev", "macsec0", "macsec device name")    // MACsec 가상 디바이스명
	flag.Parse()

	// ═══════════════════════════════════════════════════════════════════════
	// 3. TODO: Netlink API로 MACsec 인터페이스 생성
	// ═══════════════════════════════════════════════════════════════════════
	// 구현 예정 코드:
	//
	// parentLink, _ := netlink.LinkByName(*iface)
	//
	// macsecLink := &netlink.Macsec{
	//     LinkAttrs: netlink.LinkAttrs{
	//         Name:        *dev,
	//         ParentIndex: parentLink.Attrs().Index,
	//     },
	//     Encrypt:   true,  // 암호화 활성화
	//     CipherSuite: ..., // AES-GCM-128 등
	// }
	//
	// netlink.LinkAdd(macsecLink)
	// netlink.LinkSetUp(macsecLink)
	//
	// TODO: RX/TX SA 설정도 netlink API로 구현

	fmt.Printf("(stub) would create macsec device %s on %s via netlink\n", *dev, *iface)
}
