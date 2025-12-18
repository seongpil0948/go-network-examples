package main

/*
ICMP (Internet Control Message Protocol) Ping 예제
===================================================
ICMP는 OSI L3(네트워크 계층)에서 동작하는 제어 메시지 프로토콜입니다.
IP 위에서 동작하지만 TCP/UDP와 달리 포트 개념이 없습니다.

[주요 ICMP 타입]
- Type 0:  Echo Reply (ping 응답)
- Type 3:  Destination Unreachable
- Type 8:  Echo Request (ping 요청)
- Type 11: Time Exceeded (TTL 만료, traceroute에 사용)

[Echo Request/Reply 패킷 구조]
+------------------+------------------+
| IP Header (20B)  | ICMP Payload     |
+------------------+------------------+
| Version/IHL      | Type (1B)        |  - Echo Request: Type=8, Code=0
| TOS              | Code (1B)        |  - Echo Reply:   Type=0, Code=0
| Total Length     | Checksum (2B)    |
| ...              | ID (2B)          |  - 프로세스 식별용
| Protocol=1 (ICMP)| Sequence (2B)    |  - 패킷 순서 번호
| ...              | Data (가변)      |  - 임의 데이터 (RTT 측정용)
+------------------+------------------+

실행: sudo go run . <target-ip>
예시: sudo go run . 8.8.8.8
참고: ICMP raw 소켓 사용을 위해 root 권한 필요
*/

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp" // ICMP 메시지 생성/파싱 라이브러리
	"golang.org/x/net/ipv4" // IPv4 관련 상수 (ICMPTypeEcho 등)

	dpcap "example.com/network/domain/pcap" // 패킷 덤프 유틸리티
)

func main() {
	// ═══════════════════════════════════════════════════════════════════════
	// 1. 명령줄 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	var dump bool
	var dumpCount int
	var iface string
	flag.BoolVar(&dump, "dump", false, "enable live packet dump")
	flag.IntVar(&dumpCount, "dump-count", 0, "stop dump after N packets (0=unlimited)")
	flag.StringVar(&iface, "iface", "", "interface for dump (required if -dump)")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Printf("usage: sudo %s [options] <target-ip>\n", os.Args[0])
		flag.PrintDefaults()
		os.Exit(1)
	}

	// 대상 IP 파싱
	dst := net.ParseIP(flag.Arg(0)).To4()
	if dst == nil {
		log.Fatal("invalid IPv4")
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 2. ICMP 소켓 열기
	// ═══════════════════════════════════════════════════════════════════════
	// "ip4:icmp" - IPv4 raw 소켓에서 ICMP 프로토콜 사용
	// "0.0.0.0"  - 모든 로컬 인터페이스에서 수신
	// 주의: raw 소켓이므로 root 권한 필요
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		log.Fatalf("ListenPacket: %v", err)
	}
	defer c.Close()

	// ═══════════════════════════════════════════════════════════════════════
	// 3. (선택) 패킷 덤프 시작
	// ═══════════════════════════════════════════════════════════════════════
	var stopDump func()
	if dump {
		if iface == "" {
			log.Fatal("-iface required when using -dump")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancelFn, err := dpcap.StartPacketDump(ctx, dpcap.DumperConfig{
			Iface:      iface,
			Filter:     "icmp", // ICMP 패킷만 캡처
			MaxPackets: dumpCount,
		})
		if err != nil {
			log.Printf("dump start failed: %v", err)
			cancel()
		} else {
			stopDump = func() { cancel(); cancelFn() }
		}
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 4. ICMP Echo Request 메시지 생성
	// ═══════════════════════════════════════════════════════════════════════
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho, // Type 8: Echo Request
		Code: 0,                 // Code 0 (Echo Request의 유일한 코드)
		Body: &icmp.Echo{
			ID:   os.Getpid() & 0xffff,                // 프로세스 ID를 식별자로 사용 (16비트)
			Seq:  1,                                   // 시퀀스 번호 (여러 ping 시 증가)
			Data: []byte("hello from workspace icmp"), // 페이로드 (RTT 측정에 사용)
		},
	}

	// 메시지를 바이트로 직렬화 (체크섬 자동 계산)
	b, err := msg.Marshal(nil)
	if err != nil {
		log.Fatal(err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 5. Echo Request 전송 및 Reply 대기
	// ═══════════════════════════════════════════════════════════════════════
	start := time.Now()                                // RTT 측정 시작
	_ = c.SetDeadline(time.Now().Add(2 * time.Second)) // 2초 타임아웃 설정

	// ICMP Echo Request 전송
	// net.IPAddr: IP 주소만 필요 (ICMP는 포트 없음)
	if _, err = c.WriteTo(b, &net.IPAddr{IP: dst}); err != nil {
		log.Fatalf("WriteTo: %v", err)
	}

	// Echo Reply 수신 대기
	reply := make([]byte, 1500) // MTU 크기 버퍼
	n, peer, err := c.ReadFrom(reply)
	if err != nil {
		log.Fatalf("ReadFrom: %v", err) // 타임아웃 시 여기서 에러
	}

	rtt := time.Since(start) // RTT (Round-Trip Time) 계산

	// ═══════════════════════════════════════════════════════════════════════
	// 6. ICMP 응답 파싱 및 출력
	// ═══════════════════════════════════════════════════════════════════════
	// Protocol Number 1 = ICMP
	rm, err := icmp.ParseMessage(1, reply[:n])
	if err != nil {
		log.Fatalf("ParseMessage: %v", err)
	}

	// Type 0: Echo Reply (ping 성공)
	if rm.Type == ipv4.ICMPTypeEchoReply {
		fmt.Printf("ICMP echo reply from %v rtt=%v\n", peer, rtt)
	} else {
		// Type 3: Destination Unreachable 등 다른 응답
		fmt.Printf("got %+v from %v\n", rm, peer)
	}

	// 패킷 덤프 종료
	if stopDump != nil {
		stopDump()
	}
}
