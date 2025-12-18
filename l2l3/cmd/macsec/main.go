package main

/*
MACsec (Media Access Control Security) 예제
============================================
MACsec은 IEEE 802.1AE 표준으로, L2(이더넷) 수준에서 암호화를 제공합니다.
IPsec이 L3에서 동작한다면, MACsec은 L2에서 동작합니다.

[MACsec vs IPsec]
- MACsec: 이더넷 프레임 암호화 (같은 LAN 내 통신)
- IPsec:  IP 패킷 암호화 (라우팅 가능, WAN 통신)

[MACsec 패킷 구조]
일반 이더넷:
+----------+----------+------+-----+
| Dst MAC  | Src MAC  | Type | Data|
+----------+----------+------+-----+

MACsec 적용 후:
+----------+----------+--------+----------+----------------+-----+
| Dst MAC  | Src MAC  | SecTAG | 암호화된 | ICV            | FCS |
|          |          | (8B)   | Data     | (무결성 검증)  |     |
+----------+----------+--------+----------+----------------+-----+

[SecTAG 구조]
- EtherType: 0x88E5 (MACsec)
- TCI/AN:    Tag Control Info / Association Number
- SL:        Short Length (짧은 패킷용)
- PN:        Packet Number (Anti-replay용, 32비트)
- SCI:       Secure Channel Identifier (선택적, 8바이트)

[SCI (Secure Channel Identifier)]
- MAC 주소 (6바이트) + 포트 번호 (2바이트) = 8바이트
- 송신자 식별에 사용

[주요 용어]
- SA (Secure Association): 암호화 키와 파라미터 집합
- SC (Secure Channel): 단방향 통신 채널
- SAK (Secure Association Key): 실제 암호화에 사용되는 대칭키
- AN (Association Number): 0-3, 키 교체 시 사용

실행: sudo go run . -iface eth0 -peer-mac aa:bb:cc:dd:ee:ff -sak <hex>
*/

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os/exec"
	"runtime"
	"strings"

	"example.com/network/domain/security" // 보안 관련 프리플라이트 체크
)

// run: 외부 명령 실행 헬퍼
// iproute2의 'ip' 명령어를 사용하여 MACsec 설정
func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = nil // 출력 무시
	cmd.Stderr = nil
	return cmd.Run()
}

// cleanHex: 16진수 문자열에서 콜론(:) 제거 및 소문자 변환
// "AA:BB:CC" → "aabbcc"
func cleanHex(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, ":", ""))
}

// sciFromMAC: MAC 주소와 포트로 SCI(Secure Channel Identifier) 생성
// SCI = MAC(6바이트) + Port(2바이트) = 8바이트 (16진수 문자열로 16자)
// 예: MAC=aa:bb:cc:dd:ee:ff, Port=1 → "aabbccddeeff0001"
func sciFromMAC(mac net.HardwareAddr, port uint16) string {
	return fmt.Sprintf("%012x%04x", []byte(mac), port)
}

func main() {
	// ═══════════════════════════════════════════════════════════════════════
	// 1. 플랫폼 체크 (Linux 전용)
	// ═══════════════════════════════════════════════════════════════════════
	if runtime.GOOS != "linux" {
		log.Println("macsec demo skipped: requires Linux (ip/macsec netlink support)")
		return
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 2. 명령줄 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	iface := flag.String("iface", "", "physical interface (e.g. eth0)")    // 물리 인터페이스
	peerMAC := flag.String("peer-mac", "", "peer MAC (aa:bb:cc:dd:ee:ff)") // 상대방 MAC
	ipCidr := flag.String("addr", "", "macsec IP/CIDR (optional)")         // MACsec 인터페이스 IP
	keyHex := flag.String("sak", "", "SAK key hex (16/24/32 bytes)")       // 암호화 키
	port := flag.Uint("port", 1, "SCI port")                               // SCI 포트 번호
	dev := flag.String("dev", "macsec0", "macsec device name")             // MACsec 가상 디바이스명
	preflightOnly := flag.Bool("check", false, "only run preflight checks and exit")
	flag.Parse()

	if *iface == "" || *peerMAC == "" || *keyHex == "" {
		log.Fatalf("usage: sudo %s -iface eth0 -peer-mac aa:bb:.. -sak <hex>", flag.CommandLine.Name())
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 3. 프리플라이트 체크
	// ═══════════════════════════════════════════════════════════════════════
	pf, err := security.Preflight([]string{"macsec"})
	if err != nil {
		log.Printf("preflight error: %v", err)
	} else {
		fmt.Println(pf.String())
	}

	if err := pf.RequireRaw("macsec configuration"); err != nil {
		log.Fatal(err)
	}

	if *preflightOnly {
		return
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 4. SCI 계산
	// ═══════════════════════════════════════════════════════════════════════
	// Peer SCI: 상대방 MAC + 포트
	m, err := net.ParseMAC(*peerMAC)
	if err != nil {
		log.Fatal(err)
	}
	peerSCI := sciFromMAC(m, uint16(*port))

	// Local SCI: 내 MAC + 포트
	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatal(err)
	}
	if len(ifi.HardwareAddr) == 0 {
		log.Fatal("no MAC on interface")
	}
	localSCI := sciFromMAC(ifi.HardwareAddr, uint16(*port))

	// ═══════════════════════════════════════════════════════════════════════
	// 5. SAK (Secure Association Key) 검증
	// ═══════════════════════════════════════════════════════════════════════
	// AES 키 크기: 128비트(16B), 192비트(24B), 256비트(32B)
	k, err := hex.DecodeString(cleanHex(*keyHex))
	if err != nil || !(len(k) == 16 || len(k) == 24 || len(k) == 32) {
		log.Fatalf("invalid sak size: %v", err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 6. MACsec 인터페이스 생성 (ip link add)
	// ═══════════════════════════════════════════════════════════════════════
	// ip link add link eth0 macsec0 type macsec encrypt on
	// → eth0 위에 macsec0 가상 디바이스 생성, 암호화 활성화
	if err := run("ip", "link", "add", "link", *iface, *dev, "type", "macsec", "encrypt", "on"); err != nil {
		log.Fatalf("link add: %v", err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 7. TX SA (송신 Secure Association) 설정
	// ═══════════════════════════════════════════════════════════════════════
	// ip macsec add macsec0 tx sa 0 pn 1 on key 01 <hex>
	// - tx:    송신 방향
	// - sa 0:  SA 번호 0 (AN=0)
	// - pn 1:  Packet Number 초기값 1
	// - on:    SA 활성화
	// - key:   키 ID(01) + 키 값(hex)
	if err := run("ip", "macsec", "add", *dev, "tx", "sa", "0", "pn", "1", "on", "key", "01", cleanHex(*keyHex)); err != nil {
		log.Fatalf("tx sa: %v", err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 8. RX SC (수신 Secure Channel) 생성
	// ═══════════════════════════════════════════════════════════════════════
	// ip macsec add macsec0 rx sci <peer_sci> on
	// → 상대방의 SCI로 수신 채널 생성
	if err := run("ip", "macsec", "add", *dev, "rx", "sci", peerSCI, "on"); err != nil {
		log.Fatalf("rx sci: %v", err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 9. RX SA (수신 Secure Association) 설정
	// ═══════════════════════════════════════════════════════════════════════
	// ip macsec add macsec0 rx sa 0 pn 1 on sci <peer_sci> key 01 <hex>
	// → 상대방의 SC에 SA 추가 (복호화용 키 설정)
	if err := run("ip", "macsec", "add", *dev, "rx", "sa", "0", "pn", "1", "on", "sci", peerSCI, "key", "01", cleanHex(*keyHex)); err != nil {
		log.Fatalf("rx sa: %v", err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 10. 인터페이스 활성화 및 IP 설정
	// ═══════════════════════════════════════════════════════════════════════
	// ip link set macsec0 up
	if err := run("ip", "link", "set", *dev, "up"); err != nil {
		log.Fatalf("set up: %v", err)
	}

	// (선택) MACsec 인터페이스에 IP 주소 할당
	if *ipCidr != "" {
		_ = run("ip", "addr", "add", *ipCidr, "dev", *dev)
	}

	fmt.Printf("MACsec ready dev=%s localSCI=%s peerSCI=%s\n", *dev, localSCI, peerSCI)
}
