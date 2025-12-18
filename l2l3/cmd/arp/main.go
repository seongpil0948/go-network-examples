package main

/*
ARP (Address Resolution Protocol) 예제
======================================
ARP는 OSI L2(데이터링크 계층)에서 동작하며, IP 주소 → MAC 주소 변환을 수행합니다.

[ARP 동작 원리]
1. ARP Request: "IP X.X.X.X를 가진 호스트의 MAC 주소는?" (브로드캐스트)
2. ARP Reply:   "내 IP가 X.X.X.X이고 MAC은 AA:BB:CC:DD:EE:FF야" (유니캐스트)

[패킷 구조]
+-----------------+-----------------+
| Ethernet Header | ARP Payload     |
+-----------------+-----------------+
| Dst MAC (6B)    | HW Type (2B)    |  - HW Type: 0x0001 = Ethernet
| Src MAC (6B)    | Proto (2B)      |  - Proto: 0x0800 = IPv4
| EtherType (2B)  | HW Size (1B)    |  - Operation: 1=Request, 2=Reply
|    0x0806=ARP   | Proto Size (1B) |
|                 | Operation (2B)  |
|                 | Sender MAC (6B) |
|                 | Sender IP (4B)  |
|                 | Target MAC (6B) |
|                 | Target IP (4B)  |
+-----------------+-----------------+

실행: sudo go run . <interface> <target-ip>
예시: sudo go run . en0 192.168.1.1
*/

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"github.com/google/gopacket"        // 패킷 조립/파싱 라이브러리
	"github.com/google/gopacket/layers" // 각 프로토콜 계층 정의 (Ethernet, ARP, IP 등)
	"github.com/google/gopacket/pcap"   // libpcap 바인딩 - raw 패킷 송수신

	"example.com/network/domain/netutil"    // 프로젝트 내 네트워크 유틸리티
	dpcap "example.com/network/domain/pcap" // 패킷 덤프 유틸리티
)

func main() {
	// ═══════════════════════════════════════════════════════════════════════
	// 1. 명령줄 인자 파싱
	// ═══════════════════════════════════════════════════════════════════════
	var dump bool
	var dumpCount int
	flag.BoolVar(&dump, "dump", false, "enable live packet dump")                       // -dump: 패킷 덤프 활성화
	flag.IntVar(&dumpCount, "dump-count", 0, "stop dump after N packets (0=unlimited)") // -dump-count: 덤프할 패킷 수
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: sudo %s [options] -dump? <iface> <target-ip>\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()

	// 필수 인자: 인터페이스명, 대상 IP
	if flag.NArg() != 2 {
		flag.Usage()
		os.Exit(1)
	}
	ifName := flag.Arg(0)                      // 예: "en0", "eth0"
	targetIP := net.ParseIP(flag.Arg(1)).To4() // 대상 IP를 4바이트 IPv4로 변환
	if targetIP == nil {
		log.Fatal("invalid target IPv4")
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 2. 로컬 네트워크 인터페이스 정보 획득
	// ═══════════════════════════════════════════════════════════════════════
	iface, err := net.InterfaceByName(ifName) // 인터페이스 메타데이터 조회
	if err != nil {
		log.Fatal(err)
	}

	srcMAC := iface.HardwareAddr // 인터페이스의 MAC 주소 (6바이트)
	if len(srcMAC) == 0 {
		log.Fatal("no MAC on interface") // 루프백 등 MAC 없는 인터페이스 체크
	}

	srcIP, err := netutil.FirstIPv4(iface) // 해당 인터페이스의 첫 번째 IPv4 주소
	if err != nil {
		log.Fatal(err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 3. libpcap 핸들 열기 (raw 패킷 송수신용)
	// ═══════════════════════════════════════════════════════════════════════
	// OpenLive 파라미터:
	//   - ifName:   캡처할 인터페이스
	//   - 65536:    스냅샷 길이 (최대 패킷 크기)
	//   - true:     promiscuous 모드 (모든 패킷 수신)
	//   - BlockForever: 타임아웃 없음 (패킷 올 때까지 블로킹)
	handle, err := pcap.OpenLive(ifName, 65536, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	// ═══════════════════════════════════════════════════════════════════════
	// 4. ARP Request 패킷 생성
	// ═══════════════════════════════════════════════════════════════════════

	// [Ethernet 헤더]
	// DstMAC: FF:FF:FF:FF:FF:FF (브로드캐스트 - 모든 호스트에게 전송)
	// SrcMAC: 우리 인터페이스 MAC
	// EtherType: 0x0806 (ARP)
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, // 브로드캐스트
		EthernetType: layers.EthernetTypeARP,                               // 0x0806
	}

	// [ARP 페이로드]
	// Operation: 1 = ARP Request ("who-has")
	// Target HW Address: 00:00:00:00:00:00 (아직 모름 - 이걸 알아내려는 것)
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,  // 하드웨어 타입: Ethernet (1)
		Protocol:          layers.EthernetTypeIPv4,  // 프로토콜: IPv4 (0x0800)
		HwAddressSize:     6,                        // MAC 주소 길이: 6바이트
		ProtAddressSize:   4,                        // IP 주소 길이: 4바이트
		Operation:         layers.ARPRequest,        // ARP 요청 (1)
		SourceHwAddress:   []byte(srcMAC),           // 송신자 MAC (우리 MAC)
		SourceProtAddress: []byte(srcIP),            // 송신자 IP (우리 IP)
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0}, // 대상 MAC (아직 모름)
		DstProtAddress:    []byte(targetIP),         // 대상 IP (알아내고자 하는 IP)
	}

	// 패킷 직렬화 (Ethernet + ARP → 바이트 배열)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true} // 길이 필드 자동 계산
	if err := gopacket.SerializeLayers(buf, opts, eth, arp); err != nil {
		log.Fatal(err)
	}

	// ═══════════════════════════════════════════════════════════════════════
	// 5. BPF 필터 설정 (수신 패킷 필터링)
	// ═══════════════════════════════════════════════════════════════════════
	// BPF (Berkeley Packet Filter): 커널 레벨에서 패킷 필터링
	// "arp and ether dst XX:XX:XX:XX:XX:XX"
	//   → ARP 패킷 중 목적지 MAC이 우리 MAC인 것만 수신
	//   → 우리에게 오는 ARP Reply만 캡처
	bpf := fmt.Sprintf("arp and ether dst %s", srcMAC.String())
	_ = handle.SetBPFFilter(bpf)

	// 패킷 소스 생성 (채널 기반 패킷 수신)
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	// ═══════════════════════════════════════════════════════════════════════
	// 6. (선택) 패킷 덤프 시작
	// ═══════════════════════════════════════════════════════════════════════
	var stopDump func()
	if dump {
		ctx, cancel := context.WithCancel(context.Background())
		cancelFn, err := dpcap.StartPacketDump(ctx, dpcap.DumperConfig{
			Iface:      ifName,
			Filter:     "arp", // ARP 패킷만 덤프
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
	// 7. ARP Reply 수신 대기 (고루틴)
	// ═══════════════════════════════════════════════════════════════════════
	done := make(chan struct{})
	go func() {
		to := time.After(3 * time.Second) // 3초 타임아웃
		for {
			select {
			case <-to:
				// 타임아웃: ARP Reply를 받지 못함
				close(done)
				return

			case pkt := <-packetSource.Packets():
				if pkt == nil {
					continue
				}

				// ARP 계층 추출
				if al := pkt.Layer(layers.LayerTypeARP); al != nil {
					arpL := al.(*layers.ARP)

					// ARP Reply(2)이고 우리가 찾던 IP에서 온 응답인지 확인
					if arpL.Operation == layers.ARPReply &&
						net.IP(arpL.SourceProtAddress).Equal(targetIP) {
						// 성공! IP → MAC 매핑 완료
						fmt.Printf("ARP Reply from %s → MAC %s\n",
							net.IP(arpL.SourceProtAddress),         // 응답한 IP
							net.HardwareAddr(arpL.SourceHwAddress)) // 그 IP의 MAC
						close(done)
						return
					}
				}
			}
		}
	}()

	// ═══════════════════════════════════════════════════════════════════════
	// 8. ARP Request 전송
	// ═══════════════════════════════════════════════════════════════════════
	if err := handle.WritePacketData(buf.Bytes()); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Sent ARP who-has %s tell %s (%s)\n", targetIP, srcIP, srcMAC)

	// Reply 대기 (고루틴 종료까지 블로킹)
	<-done

	// 패킷 덤프 종료
	if stopDump != nil {
		stopDump()
	}
}
