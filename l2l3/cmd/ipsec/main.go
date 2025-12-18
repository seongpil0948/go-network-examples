//go:build linux

package main

/*
IPsec XFRM Transport Mode 예제 (Linux 전용)
============================================
IPsec은 IP 계층에서 패킷 암호화(ESP) 및 인증(AH)을 제공합니다.
Linux에서는 XFRM(Transform) 프레임워크로 IPsec을 구현합니다.

[IPsec 모드]
1. Transport Mode: 페이로드만 암호화 (호스트 간 통신)
   +------------+------------+----------------+
   | IP Header  | ESP Header | 암호화된 Data  |
   | (원본)     | (SPI,Seq)  | + ESP Trailer  |
   +------------+------------+----------------+

2. Tunnel Mode: 전체 IP 패킷 암호화 (VPN, 게이트웨이 간)
   +------------+------------+-------------------+
   | 새 IP Hdr  | ESP Header | 암호화된 원본 패킷 |
   +------------+------------+-------------------+

[XFRM 구성 요소]
1. State (SA - Security Association):
   - SPI (Security Parameter Index): SA 식별자
   - 암호화 알고리즘 및 키
   - 송신자/수신자 IP

2. Policy:
   - 어떤 트래픽에 IPsec 적용할지 결정
   - src/dst IP, 방향(IN/OUT)

[ESP (Encapsulating Security Payload)]
- Protocol Number: 50
- 암호화 + 무결성 보장
- 사용하는 알고리즘: AES-GCM (AEAD)

실행: sudo go run . -local <ip> -peer <ip> -key-out <hex> -key-in <hex>
확인: ip xfrm state / ip xfrm policy
*/

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/vishvananda/netlink" // Linux netlink 라이브러리 (XFRM 제어, XFRM_PROTO_ESP 등 상수 포함)

	"example.com/network/domain/security" // 보안 관련 프리플라이트 체크
)

// mustIP4: IPv4 주소 파싱 헬퍼 (실패 시 프로그램 종료)
func mustIP4(s string) net.IP {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		log.Fatalf("invalid IPv4: %s", s)
	}
	return ip
}

// mustHex: 16진수 문자열 → 바이트 배열 변환 헬퍼
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		log.Fatalf("hex decode: %v", err)
	}
	return b
}

// addState: XFRM SA (Security Association) 추가
// SA는 암호화 키와 알고리즘 정보를 담고 있음
func addState(src, dst net.IP, spi uint32, aeadKey []byte) error {
	st := &netlink.XfrmState{
		Src:   src,                         // 송신자 IP
		Dst:   dst,                         // 수신자 IP
		Proto: netlink.XFRM_PROTO_ESP,      // 프로토콜: ESP (50)
		Mode:  netlink.XFRM_MODE_TRANSPORT, // 모드: Transport (페이로드만 암호화)
		Spi:   int(spi),                    // SPI: SA 식별자 (수신측에서 키 찾을 때 사용)

		// AEAD (Authenticated Encryption with Associated Data)
		// AES-GCM: 암호화 + 무결성을 동시에 제공
		Aead: &netlink.XfrmStateAlgo{
			Name:   "rfc4106(gcm(aes))", // AES-GCM (RFC 4106)
			Key:    aeadKey,             // 암호화 키 (16/24/32바이트) + 솔트 (4바이트)
			ICVLen: 128,                 // ICV (Integrity Check Value) 길이: 128비트
		},

		ReplayWindow: 32, // Anti-replay 윈도우 크기 (중복/재전송 공격 방지)
	}
	return netlink.XfrmStateAdd(st)
}

// addPolicy: XFRM Policy 추가
// Policy는 어떤 트래픽에 IPsec을 적용할지 결정
func addPolicy(src, dst net.IP, dir netlink.Dir) error {
	p := &netlink.XfrmPolicy{
		// 매칭 조건: src → dst 트래픽
		Src: &net.IPNet{IP: src, Mask: net.CIDRMask(32, 32)}, // /32 = 단일 호스트
		Dst: &net.IPNet{IP: dst, Mask: net.CIDRMask(32, 32)},
		Dir: dir, // 방향: XFRM_DIR_OUT (송신) 또는 XFRM_DIR_IN (수신)

		// 템플릿: 이 정책에 매칭되면 어떤 SA 사용할지
		Tmpls: []netlink.XfrmPolicyTmpl{{
			Src:   src,
			Dst:   dst,
			Proto: netlink.XFRM_PROTO_ESP,      // ESP 프로토콜 사용
			Mode:  netlink.XFRM_MODE_TRANSPORT, // Transport 모드
			Reqid: 1,                           // Request ID (SA 그룹화용)
		}},
	}
	return netlink.XfrmPolicyAdd(p)
}

func main() {
	// ═══════════════════════════════════════════════════════════════════════
	// 1. 명령줄 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	local := flag.String("local", "", "local IPv4")                       // 로컬 IP
	peer := flag.String("peer", "", "peer IPv4")                          // 상대방 IP
	spiOut := flag.Uint("spi-out", 0x1001, "OUT SPI")                     // 송신용 SPI (기본값: 0x1001)
	spiIn := flag.Uint("spi-in", 0x1002, "IN SPI")                        // 수신용 SPI (기본값: 0x1002)
	keyOut := flag.String("key-out", "", "local->peer AEAD key+salt hex") // 송신 키
	keyIn := flag.String("key-in", "", "peer->local AEAD key+salt hex")   // 수신 키
	preflightOnly := flag.Bool("check", false, "only run preflight checks and exit")
	flag.Parse()

	if *local == "" || *peer == "" || *keyOut == "" || *keyIn == "" {
		log.Fatalf("usage: sudo %s -local <ip> -peer <ip> -key-out <hex> -key-in <hex>", os.Args[0])
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 2. 프리플라이트 체크 (시스템 요구사항 확인)
	// ═══════════════════════════════════════════════════════════════════════
	// ESP4 모듈이 로드되어 있는지, 권한이 있는지 등 확인
	pf, err := security.Preflight([]string{"esp4"})
	if err != nil {
		log.Printf("preflight error: %v", err)
	} else {
		fmt.Println(pf.String())
	}

	// raw 소켓 권한 필요 (XFRM 조작에 CAP_NET_ADMIN 필요)
	if err := pf.RequireRaw("ipsec xfrm state"); err != nil {
		log.Fatal(err)
	}

	if *preflightOnly {
		return
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 3. 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	lip, pip := mustIP4(*local), mustIP4(*peer)
	kOut, kIn := mustHex(*keyOut), mustHex(*keyIn)
	// AES-GCM 키 구조: 키(16/24/32바이트) + 솔트(4바이트)
	// 예: AES-128-GCM = 16 + 4 = 20바이트

	// ═══════════════════════════════════════════════════════════════════════
	// 4. XFRM SA (Security Association) 추가
	// ═══════════════════════════════════════════════════════════════════════
	// 양방향 통신을 위해 두 개의 SA 필요:
	// - Outbound SA: local → peer (spiOut 사용)
	// - Inbound SA:  peer → local (spiIn 사용)
	if err := addState(lip, pip, uint32(*spiOut), kOut); err != nil {
		log.Fatalf("state add out: %v", err)
	}
	if err := addState(pip, lip, uint32(*spiIn), kIn); err != nil {
		log.Fatalf("state add in: %v", err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 5. XFRM Policy 추가
	// ═══════════════════════════════════════════════════════════════════════
	// Policy: 이 트래픽은 반드시 IPsec으로 처리해야 함
	// - OUT Policy: local→peer 송신 트래픽에 ESP 적용
	// - IN Policy:  peer→local 수신 트래픽은 ESP로 도착해야 함
	if err := addPolicy(lip, pip, netlink.XFRM_DIR_OUT); err != nil {
		log.Fatalf("policy out: %v", err)
	}
	if err := addPolicy(lip, pip, netlink.XFRM_DIR_IN); err != nil {
		log.Fatalf("policy in: %v", err)
	}

	fmt.Println("IPsec transport mode configured. Check with 'ip xfrm state' and 'ip xfrm policy'.")
}
