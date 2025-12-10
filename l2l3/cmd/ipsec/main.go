//go:build linux

package main

// Simplified from Network2.md IPsec XFRM transport example.

import (
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"example.com/network/domain/security"
)

func mustIP4(s string) net.IP { ip := net.ParseIP(s).To4(); if ip == nil { log.Fatalf("invalid IPv4: %s", s) }; return ip }
func mustHex(s string) []byte { b, err := hex.DecodeString(s); if err != nil { log.Fatalf("hex decode: %v", err) }; return b }

func addState(src, dst net.IP, spi uint32, aeadKey []byte) error {
	st := &netlink.XfrmState{Src: src, Dst: dst, Proto: unix.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT, Spi: int(spi), Aead: &netlink.XfrmStateAlgo{Name: "rfc4106(gcm(aes))", Key: aeadKey, ICVLen:128}, ReplayWindow:32}
	return netlink.XfrmStateAdd(st)
}
func addPolicy(src, dst net.IP, dir netlink.Dir) error {
	p := &netlink.XfrmPolicy{Src: &net.IPNet{IP: src, Mask: net.CIDRMask(32,32)}, Dst: &net.IPNet{IP: dst, Mask: net.CIDRMask(32,32)}, Dir: dir, Tmpls: []netlink.XfrmPolicyTmpl{{Src: src, Dst: dst, Proto: unix.XFRM_PROTO_ESP, Mode: netlink.XFRM_MODE_TRANSPORT, Reqid:1}}}
	return netlink.XfrmPolicyAdd(p)
}

func main(){
	local := flag.String("local", "", "local IPv4")
	peer := flag.String("peer", "", "peer IPv4")
	spiOut := flag.Uint("spi-out", 0x1001, "OUT SPI")
	spiIn := flag.Uint("spi-in", 0x1002, "IN SPI")
	keyOut := flag.String("key-out", "", "local->peer AEAD key+salt hex")
	keyIn := flag.String("key-in", "", "peer->local AEAD key+salt hex")
	preflightOnly := flag.Bool("check", false, "only run preflight checks and exit")
	flag.Parse()
	if *local=="" || *peer=="" || *keyOut=="" || *keyIn=="" { log.Fatalf("usage: sudo %s -local <ip> -peer <ip> -key-out <hex> -key-in <hex>", os.Args[0]) }

	pf, err := security.Preflight([]string{"esp4"})
	if err != nil { log.Printf("preflight error: %v", err) } else { fmt.Println(pf.String()) }
	if err := pf.RequireRaw("ipsec xfrm state"); err != nil { log.Fatal(err) }
	if *preflightOnly { return }
	lip, pip := mustIP4(*local), mustIP4(*peer)
	kOut, kIn := mustHex(*keyOut), mustHex(*keyIn)
	if err := addState(lip, pip, uint32(*spiOut), kOut); err != nil { log.Fatalf("state add out: %v", err) }
	if err := addState(pip, lip, uint32(*spiIn), kIn); err != nil { log.Fatalf("state add in: %v", err) }
	if err := addPolicy(lip, pip, netlink.XFRM_DIR_OUT); err != nil { log.Fatalf("policy out: %v", err) }
	if err := addPolicy(lip, pip, netlink.XFRM_DIR_IN); err != nil { log.Fatalf("policy in: %v", err) }
	fmt.Println("IPsec transport mode configured. Check with 'ip xfrm state' and 'ip xfrm policy'.")
}
