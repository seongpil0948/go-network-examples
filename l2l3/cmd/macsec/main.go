package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os/exec"
	"runtime"
	"strings"

	"example.com/network/domain/security"
)

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run()
}

func cleanHex(s string) string { return strings.ToLower(strings.ReplaceAll(s, ":", "")) }
func sciFromMAC(mac net.HardwareAddr, port uint16) string {
	return fmt.Sprintf("%012x%04x", []byte(mac), port)
}

func main() {
	if runtime.GOOS != "linux" {
		log.Println("macsec demo skipped: requires Linux (ip/macsec netlink support)")
		return
	}
	iface := flag.String("iface", "", "physical interface (e.g. eth0)")
	peerMAC := flag.String("peer-mac", "", "peer MAC (aa:bb:cc:dd:ee:ff)")
	ipCidr := flag.String("addr", "", "macsec IP/CIDR (optional)")
	keyHex := flag.String("sak", "", "SAK key hex (16/24/32 bytes)")
	port := flag.Uint("port", 1, "SCI port")
	dev := flag.String("dev", "macsec0", "macsec device name")
	preflightOnly := flag.Bool("check", false, "only run preflight checks and exit")
	flag.Parse()
	if *iface == "" || *peerMAC == "" || *keyHex == "" {
		log.Fatalf("usage: sudo %s -iface eth0 -peer-mac aa:bb:.. -sak <hex>", flag.CommandLine.Name())
	}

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

	m, err := net.ParseMAC(*peerMAC)
	if err != nil {
		log.Fatal(err)
	}
	peerSCI := sciFromMAC(m, uint16(*port))
	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatal(err)
	}
	if len(ifi.HardwareAddr) == 0 {
		log.Fatal("no MAC on interface")
	}
	localSCI := sciFromMAC(ifi.HardwareAddr, uint16(*port))
	k, err := hex.DecodeString(cleanHex(*keyHex))
	if err != nil || !(len(k) == 16 || len(k) == 24 || len(k) == 32) {
		log.Fatalf("invalid sak size: %v", err)
	}

	if err := run("ip", "link", "add", "link", *iface, *dev, "type", "macsec", "encrypt", "on"); err != nil {
		log.Fatalf("link add: %v", err)
	}
	if err := run("ip", "macsec", "add", *dev, "tx", "sa", "0", "pn", "1", "on", "key", "01", cleanHex(*keyHex)); err != nil {
		log.Fatalf("tx sa: %v", err)
	}
	if err := run("ip", "macsec", "add", *dev, "rx", "sci", peerSCI, "on"); err != nil {
		log.Fatalf("rx sci: %v", err)
	}
	if err := run("ip", "macsec", "add", *dev, "rx", "sa", "0", "pn", "1", "on", "sci", peerSCI, "key", "01", cleanHex(*keyHex)); err != nil {
		log.Fatalf("rx sa: %v", err)
	}
	if err := run("ip", "link", "set", *dev, "up"); err != nil {
		log.Fatalf("set up: %v", err)
	}
	if *ipCidr != "" {
		_ = run("ip", "addr", "add", *ipCidr, "dev", *dev)
	}
	fmt.Printf("MACsec ready dev=%s localSCI=%s peerSCI=%s\n", *dev, localSCI, peerSCI)
}
