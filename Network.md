좋아요! OSI 2/3/4 계층별로 “실제로 통신”이 일어나는 최소 예제를 Go로 각각 준비했어요.
(리눅스 기준, Amazon Linux·Ubuntu 등. L2/L3는 ROOT 권한이나 `CAP_NET_RAW`/`CAP_NET_ADMIN` 권한이 필요합니다.)

---

# L2 (Data Link): ARP 요청/응답 보내고 받기 (Ethernet 프레임 조립)

**개요**: 특정 IP의 MAC 주소를 알아내기 위해, 이더넷 브로드캐스트(FF\:FF\:FF\:FF\:FF\:FF)로 ARP Request를 송신하고, 상대의 ARP Reply를 수신합니다.
**포인트**: 이더넷 헤더 + ARP 페이로드 직접 생성 → pcap으로 주입/수신.

```go
// l2_arp.go
package main

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func ifaceIPv4(iface *net.Interface) (net.IP, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			ip := ipnet.IP.To4()
			if ip != nil {
				return ip, nil
			}
		}
	}
	return nil, errors.New("no IPv4 on interface")
}

func main() {
	if len(os.Args) != 3 {
		fmt.Printf("usage: sudo %s <iface> <target-ip>\n", os.Args[0])
		os.Exit(1)
	}
	ifName := os.Args[1]
	targetIP := net.ParseIP(os.Args[2]).To4()
	if targetIP == nil {
		log.Fatal("invalid target IPv4")
	}

	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		log.Fatal(err)
	}
	srcMAC := iface.HardwareAddr
	if len(srcMAC) == 0 {
		log.Fatal("no MAC on interface")
	}
	srcIP, err := ifaceIPv4(iface)
	if err != nil {
		log.Fatal(err)
	}

	handle, err := pcap.OpenLive(ifName, 65536, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	// ARP 요청 패킷 구성 (Ethernet + ARP)
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: []byte(srcIP),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    []byte(targetIP),
	}

	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: false, // ARP는 체크섬 없음
	}, eth, arp); err != nil {
		log.Fatal(err)
	}

	// ARP Reply만 잡도록 필터 설정 (상대가 우리에게 답한 것)
	bpf := fmt.Sprintf("arp and ether dst %s", srcMAC.String())
	if err := handle.SetBPFFilter(bpf); err != nil {
		log.Printf("SetBPFFilter failed (continue anyway): %v", err)
	}

	// 수신 루프
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	done := make(chan struct{})
	go func() {
		timeout := time.After(3 * time.Second)
		for {
			select {
			case <-timeout:
				close(done)
				return
			case pkt := <-packetSource.Packets():
				if pkt == nil {
					continue
				}
				if al := pkt.Layer(layers.LayerTypeARP); al != nil {
					arp, _ := al.(*layers.ARP)
					if arp.Operation == layers.ARPReply &&
						net.IP(arp.SourceProtAddress).Equal(targetIP) {
						fmt.Printf("ARP Reply from %s → MAC %s\n",
							net.IP(arp.SourceProtAddress).String(),
							net.HardwareAddr(arp.SourceHwAddress).String())
						close(done)
						return
					}
				}
			}
		}
	}()

	// 송신
	if err := handle.WritePacketData(buf.Bytes()); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Sent ARP request: who-has %s? tell %s (%s)\n",
		targetIP.String(), srcIP.String(), srcMAC.String())

	<-done
}
```

**빌드 & 실행**

```bash
# 의존성
go mod init l2arp && go get github.com/google/gopacket@latest
# (리눅스에서 libpcap-dev 필요: Amazon Linux는 `sudo dnf install libpcap-devel` 등)

go build -o l2_arp l2_arp.go

# root 또는 capability 부여(권장은 root)
sudo ./l2_arp eth0 192.168.0.10
```

---

# L3 (Network): RAW ICMP Echo (Ping) 송수신

**개요**: IP 레벨에서 직접 ICMP Echo Request를 보내고 Reply를 받습니다(이더넷 헤더 없음).
**포인트**: `golang.org/x/net/icmp`, `ipv4` 사용. `CAP_NET_RAW` 필요.

```go
// l3_icmp_ping.go
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Printf("usage: sudo %s <target-ip>\n", os.Args[0])
		os.Exit(1)
	}
	dst := net.ParseIP(os.Args[1]).To4()
	if dst == nil {
		log.Fatal("invalid IPv4")
	}

	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		log.Fatalf("ListenPacket: %v", err)
	}
	defer c.Close()

	// ICMP Echo Request
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   os.Getpid() & 0xffff,
			Seq:  1,
			Data: []byte("hello from golang icmp"),
		},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		log.Fatal(err)
	}

	start := time.Now()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		log.Fatal(err)
	}

	_, err = c.WriteTo(b, &net.IPAddr{IP: dst})
	if err != nil {
		log.Fatalf("WriteTo: %v", err)
	}

	reply := make([]byte, 1500)
	n, peer, err := c.ReadFrom(reply)
	if err != nil {
		log.Fatalf("ReadFrom: %v", err)
	}
	rtt := time.Since(start)

	rm, err := icmp.ParseMessage(1, reply[:n]) // 1 = protocol ICMP
	if err != nil {
		log.Fatalf("ParseMessage: %v", err)
	}

	switch rm.Type {
	case ipv4.ICMPTypeEchoReply:
		fmt.Printf("ICMP echo reply from %v, rtt=%v\n", peer, rtt)
	default:
		fmt.Printf("got %+v from %v\n", rm, peer)
	}
}
```

**빌드 & 실행**

```bash
go mod init l3icmp && go get golang.org/x/net@latest
go build -o l3_icmp_ping l3_icmp_ping.go

# 권한 설정 (둘 중 하나)
sudo ./l3_icmp_ping 8.8.8.8
# 또는 바이너리에 RAW 권한 부여
# sudo setcap cap_net_raw+ep ./l3_icmp_ping && ./l3_icmp_ping 8.8.8.8
```

---

# L4 (Transport): TCP 에코 서버/클라이언트

**개요**: TCP는 커널이 세션/재전송/흐름제어를 처리합니다. 애플리케이션은 `net` 패키지로 송수신.
**포인트**: 서버는 받은 바이트를 그대로 돌려주고, 클라이언트는 한 줄 보내고 응답을 출력.

```go
// l4_tcp_echo_server.go
package main

import (
	"io"
	"log"
	"net"
)

func main() {
	ln, err := net.Listen("tcp", ":9000")
	if err != nil {
		log.Fatal(err)
	}
	log.Println("TCP echo server listening on :9000")
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Println("accept:", err)
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			// 들어온 것을 그대로 다시 씀
			_, _ = io.Copy(c, c)
		}(conn)
	}
}
```

```go
// l4_tcp_echo_client.go
package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Printf("usage: %s <server-addr:port>\n", os.Args[0])
		os.Exit(1)
	}
	addr := os.Args[1]

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	fmt.Fprintln(conn, "hello L4 TCP") // 한 줄 전송
	reply, _ := bufio.NewReader(conn).ReadString('\n')
	fmt.Printf("echo reply: %s", reply)
}
```

**빌드 & 실행**

```bash
go build -o l4_tcp_echo_server l4_tcp_echo_server.go
go build -o l4_tcp_echo_client l4_tcp_echo_client.go

# 터미널 1
./l4_tcp_echo_server

# 터미널 2
./l4_tcp_echo_client 127.0.0.1:9000
# 출력 예: echo reply: hello L4 TCP
```

---

## 참고/운영 팁

* **권한**

  * L2(PCAP), L3(RAW ICMP)는 일반적으로 root가 필요합니다. 바이너리에 능력(capability)을 부여하면 비루트 실행도 가능:

    ```bash
    sudo setcap cap_net_raw,cap_net_admin+ep ./l2_arp
    sudo setcap cap_net_raw+ep ./l3_icmp_ping
    ```
* **방화벽/보안그룹**

  * L3/L4 테스트 시 ICMP/TCP 포트를 OS 방화벽에서 허용해야 합니다.
* **플랫폼**

  * macOS는 RAW ICMP에 제약이 있어 `"udp4"` 모드 등을 써야 하는데, 본 예제는 **리눅스** 기준입니다.
* **대안 (UDP 예시)**

  * L4를 UDP로 보고 싶다면 `net.ListenUDP`, `net.DialUDP`로 거의 같은 패턴으로 구현하면 됩니다.

원하시면 위 코드에 대해 “패킷 캡처로 실제 프레임/헤더를 확인하는 tcpdump 명령”이나 “VXLAN/EVPN처럼 L2 over L3 실습”까지 확장 예제도 붙여드릴게요.
