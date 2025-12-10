좋습니다! “계층별 암호화”로 **L2=MACsec**, **L3=IPsec(XFRM/ESP)**, **L4=TLS**를 Go로 바로 돌려볼 수 있게 최소 예제를 드립니다.
모두 **Linux + root 권한**(또는 적절한 capability)이 필요합니다.

---

# L2 — MACsec (IEEE 802.1AE) : 정적 키(Static SAK) 프로비저닝

> 커널 MACsec 드라이버를 `ip`(iproute2)로 구성하는 절차를 Go에서 자동화합니다.
> (프로덕션은 보통 MKA(802.1X/802.1AE)로 키 관리하지만, 여기선 학습용으로 **정적 키** 사용)

```go
// macsec_static.go
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
)

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func cleanHex(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, ":", ""))
}

// SCI = 6바이트 MAC + 2바이트 Port (big-endian), 16진수 문자열
func sciFromMAC(mac net.HardwareAddr, port uint16) string {
	m := []byte(mac)
	return fmt.Sprintf("%012x%04x", m, port)
}

func main() {
	iface := flag.String("iface", "", "물리 인터페이스 (예: eth0)")
	peerMAC := flag.String("peer-mac", "", "상대 MAC 주소 (aa:bb:cc:dd:ee:ff)")
	ipCidr := flag.String("addr", "", "macsec0 IP/CIDR (예: 192.0.2.1/31) - 선택")
	keyHex := flag.String("sak", "", "SAK 키(hex, 16/32/48바이트: AES-128/192/256)")
	port := flag.Uint("port", 1, "SCI 포트 번호 (기본 1)")
	dev := flag.String("dev", "macsec0", "생성할 MACsec 디바이스명")
	flag.Parse()

	if *iface == "" || *peerMAC == "" || *keyHex == "" {
		log.Fatalf("usage: sudo %s -iface eth0 -peer-mac aa:bb:... -sak <hex> [-addr 192.0.2.1/31] [-port 1] [-dev macsec0]", os.Args[0])
	}
	m, err := net.ParseMAC(*peerMAC)
	if err != nil {
		log.Fatal(err)
	}
	peerSCI := sciFromMAC(m, uint16(*port))

	// 로컬 MAC 조회
	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatal(err)
	}
	if len(ifi.HardwareAddr) == 0 {
		log.Fatal("로컬 인터페이스에 MAC이 없습니다")
	}
	localSCI := sciFromMAC(ifi.HardwareAddr, uint16(*port))

	// 키 유효성
	k, err := hex.DecodeString(cleanHex(*keyHex))
	if err != nil || !(len(k) == 16 || len(k) == 24 || len(k) == 32) {
		log.Fatalf("sak 길이가 올바르지 않습니다 (16/24/32바이트 허용): %v", err)
	}

	// 1) macsec 링크 생성 (encrypt on)
	if err := run("ip", "link", "add", "link", *iface, *dev, "type", "macsec", "encrypt", "on"); err != nil {
		log.Fatalf("macsec 링크 생성 실패: %v", err)
	}

	// 2) TX SA 구성 (AN=0, PN=1, key-id=01)
	if err := run("ip", "macsec", "add", *dev, "tx", "sa", "0", "pn", "1", "on",
		"key", "01", cleanHex(*keyHex)); err != nil {
		log.Fatalf("TX SA 구성 실패: %v", err)
	}

	// 3) RX SCI/SA 구성 (상대 SCI 등록 후 SA 추가)
	if err := run("ip", "macsec", "add", *dev, "rx", "sci", peerSCI, "on"); err != nil {
		log.Fatalf("RX SCI 추가 실패: %v", err)
	}
	if err := run("ip", "macsec", "add", *dev, "rx", "sa", "0", "pn", "1", "on", "sci", peerSCI,
		"key", "01", cleanHex(*keyHex)); err != nil {
		log.Fatalf("RX SA 구성 실패: %v", err)
	}

	// 4) 링크 업 + (선택) IP 주소 할당
	if err := run("ip", "link", "set", *dev, "up"); err != nil {
		log.Fatalf("macsec 링크 업 실패: %v", err)
	}
	if *ipCidr != "" {
		if err := run("ip", "addr", "add", *ipCidr, "dev", *dev); err != nil {
			log.Fatalf("IP 추가 실패: %v", err)
		}
	}

	fmt.Printf("MACsec 준비 완료\n")
	fmt.Printf("  iface=%s, dev=%s, localSCI=%s, peerSCI=%s\n", *iface, *dev, localSCI, peerSCI)
	fmt.Println("확인: `ip macsec show`, `ethtool -S macsec0`(카운터), `tcpdump -i <underlay> ether proto 0x88e5`")
}
```

**사용 예 (서로 같은 키 사용, 양단 모두 실행):**

```bash
# A쪽
sudo go run macsec_static.go -iface eth0 -peer-mac 02:11:22:33:44:55 -sak 00112233445566778899aabbccddeeff -addr 192.0.2.1/31

# B쪽
sudo go run macsec_static.go -iface eth0 -peer-mac 02:aa:bb:cc:dd:ee -sak 00112233445566778899aabbccddeeff -addr 192.0.2.2/31
```

> 이제 `macsec0` 인터페이스끼리 ping/tcp 통신을 하면 L2에서 암호화됩니다. (언더레이 캡처 시 **EtherType 0x88e5** MACsec 프레임 관찰 가능)

---

# L3 — IPsec (XFRM/ESP, Transport 모드, AES-GCM)

> Go에서 **vishvananda/netlink**의 XFRM API로 **State/Policy**를 구성합니다.
> (RFC4106 AES-GCM은 키+salt가 필요합니다. Linux XFRM AEAD는 보통 **키(16/24/32) + salt(4)** = 20/28/36바이트를 기대합니다.)

```go
// ipsec_xfrm_transport.go
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func mustIP4(s string) net.IP {
	ip := net.ParseIP(s).To4()
	if ip == nil {
		log.Fatalf("invalid IPv4: %s", s)
	}
	return ip
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		log.Fatalf("hex decode: %v", err)
	}
	return b
}

func addState(src, dst net.IP, spi uint32, aeadKey []byte) error {
	st := &netlink.XfrmState{
		Src:   src,
		Dst:   dst,
		Proto: unix.XFRM_PROTO_ESP,
		Mode:  netlink.XFRM_MODE_TRANSPORT,
		Spi:   int(spi),
		Aead: &netlink.XfrmStateAlgo{
			Name:   "rfc4106(gcm(aes))", // AES-GCM (IPsec)
			Key:    aeadKey,            // key||salt (예: 16+4=20바이트)
			ICVLen: 128,                // 128-bit ICV
		},
		ReplayWindow: 32,
	}
	return netlink.XfrmStateAdd(st)
}

func addPolicy(src, dst net.IP, dir netlink.Dir) error {
	p := &netlink.XfrmPolicy{
		Src: &net.IPNet{IP: src, Mask: net.CIDRMask(32, 32)},
		Dst: &net.IPNet{IP: dst, Mask: net.CIDRMask(32, 32)},
		Dir: dir, // XFRM_DIR_OUT / IN
		Tmpls: []netlink.XfrmPolicyTmpl{
			{
				Src:   src,
				Dst:   dst,
				Proto: unix.XFRM_PROTO_ESP,
				Mode:  netlink.XFRM_MODE_TRANSPORT,
				Reqid: 1,
			},
		},
	}
	return netlink.XfrmPolicyAdd(p)
}

func main() {
	local := flag.String("local", "", "로컬 IPv4")
	peer := flag.String("peer", "", "상대 IPv4")
	spiOut := flag.Uint("spi-out", 0x1001, "OUT 방향 SPI (예: 0x1001)")
	spiIn := flag.Uint("spi-in", 0x1002, "IN 방향 SPI (예: 0x1002)")
	keyOut := flag.String("key-out", "", "로컬→상대 AEAD 키(hex, 키+salt. 예: 20바이트)")
	keyIn := flag.String("key-in", "", "상대→로컬 AEAD 키(hex, 키+salt. 예: 20바이트)")
	flag.Parse()

	if *local == "" || *peer == "" || *keyOut == "" || *keyIn == "" {
		log.Fatalf("usage: sudo %s -local 198.51.100.1 -peer 198.51.100.2 -spi-out 0x1001 -spi-in 0x1002 -key-out <hex20/28/36> -key-in <hex20/28/36>", os.Args[0])
	}

	lip := mustIP4(*local)
	pip := mustIP4(*peer)
	kOut := mustHex(*keyOut)
	kIn := mustHex(*keyIn)

	// 1) State (로컬→상대)
	if err := addState(lip, pip, uint32(*spiOut), kOut); err != nil {
		log.Fatalf("state add out: %v", err)
	}
	// 2) State (상대→로컬)
	if err := addState(pip, lip, uint32(*spiIn), kIn); err != nil {
		log.Fatalf("state add in: %v", err)
	}
	// 3) Policy (OUT)
	if err := addPolicy(lip, pip, netlink.XFRM_DIR_OUT); err != nil {
		log.Fatalf("policy add out: %v", err)
	}
	// 4) Policy (IN)
	if err := addPolicy(lip, pip, netlink.XFRM_DIR_IN); err != nil {
		log.Fatalf("policy add in: %v", err)
	}
	fmt.Println("IPsec(ESP, transport) 설정 완료.")
	fmt.Println("확인: `ip xfrm state`, `ip xfrm policy`")
}
```

**모듈 준비**

```bash
go mod init ipsecxfrm && go get github.com/vishvananda/netlink@latest golang.org/x/sys@latest
```

**실행 예 (양단 대칭으로 실행)**
키는 **AES-128-GCM(16바이트)+salt(4바이트)=20바이트** 예시:

```bash
# A쪽(198.51.100.1)에서
sudo go run ipsec_xfrm_transport.go \
  -local 198.51.100.1 -peer 198.51.100.2 \
  -spi-out 0x1001 -spi-in 0x1002 \
  -key-out 00112233445566778899aabbccddeeff1122 \
  -key-in  0102030405060708090a0b0c0d0e0f101112

# B쪽(198.51.100.2)에서 (IN/OUT 반대로)
sudo go run ipsec_xfrm_transport.go \
  -local 198.51.100.2 -peer 198.51.100.1 \
  -spi-out 0x1002 -spi-in 0x1001 \
  -key-out 0102030405060708090a0b0c0d0e0f101112 \
  -key-in  00112233445566778899aabbccddeeff1122
```

> 이제 두 IP 간의 트래픽(TCP/UDP/ICMP 등)이 **L3에서 ESP로 암호화**됩니다.
> 언더레이에서 `tcpdump -i eth0 -n esp`로 ESP 패킷을 확인할 수 있습니다.

---

# L4 — TLS(예: TLS Echo) : 애플리케이션 계층 암호화

> 가장 간단한 **TLS echo 서버/클라이언트**입니다. (서버는 self-signed cert 사용)

```go
// tls_echo_server.go
package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"net"
	"time"
	"io"
)

func selfSignedCert() (tls.Certificate, error) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{CommonName: "tls-echo"},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(365*24*time.Hour),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return tls.X509KeyPair(certPEM, keyPEM)
}

func main() {
	cert, err := selfSignedCert()
	if err != nil { log.Fatal(err) }
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ln, err := tls.Listen("tcp", ":9443", cfg)
	if err != nil { log.Fatal(err) }
	log.Println("TLS echo server :9443")
	for {
		conn, err := ln.Accept()
		if err != nil { log.Println(err); continue }
		go func(c net.Conn) {
			defer c.Close()
			io.Copy(c, c)
		}(conn)
	}
}
```

```go
// tls_echo_client.go
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
)

func main() {
	addr := "127.0.0.1:9443"
	if len(os.Args) > 1 { addr = os.Args[1] }

	cfg := &tls.Config{
		// 데모용: 서버 self-signed 허용
		InsecureSkipVerify: true,
	}
	conn, err := tls.Dial("tcp", addr, cfg)
	if err != nil { log.Fatal(err) }
	defer conn.Close()

	fmt.Fprintln(conn, "hello TLS L4")
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	fmt.Printf("echo: %s", string(buf[:n]))
}
```

**빌드/실행**

```bash
go build -o tls_echo_server tls_echo_server.go
go build -o tls_echo_client tls_echo_client.go

./tls_echo_server &
./tls_echo_client 127.0.0.1:9443
```

---

## 운영/검증 팁

* **권한**

  * MACsec/IPsec 설정은 root 필요. 바이너리에 capability를 주려면:

    ```bash
    sudo setcap cap_net_admin,cap_net_raw+ep ./ipsec_xfrm_transport
    ```
* **검증**

  * MACsec: `ip macsec show`, `ethtool -S macsec0`, 언더레이 `tcpdump -i <물리링크> ether proto 0x88e5`
  * IPsec: `ip xfrm state`, `ip xfrm policy`, 언더레이 `tcpdump -i eth0 -n esp`
  * TLS: 애플리케이션 레벨에서 평문이 보이지 않음(중간에서 캡처해도 TLS 레코드)
* **주의**

  * MACsec 정적 키 방식은 재키잉·멤버십 관리가 없어 실전엔 MKA 권장.
  * IPsec AEAD 키는 방향별로 상이(동일 키 재사용 지양). SPI는 충돌 없이 관리.
  * 방화벽/보안그룹에서 ESP(프로토콜 50) 또는 NAT-T(UDP/4500) 고려(본 예제는 호스트-호스트, NAT 미사용 가정).

필요하시면 **MACsec을 Go의 netlink API로 구성하는 버전**, **IPsec 터널 모드(가상 서브넷 암호화)**, **IKEv2(StrongSwan)와 연동하는 자동화 스크립트**, **TLS 상에서 mTLS/ALPN** 예제도 이어서 드릴게요.
