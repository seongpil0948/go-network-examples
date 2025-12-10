package main

// Derived from Network.md L3 ICMP ping example.

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	dpcap "example.com/network/domain/pcap"
)

func main(){
	var dump bool
	var dumpCount int
	var iface string
	flag.BoolVar(&dump, "dump", false, "enable live packet dump")
	flag.IntVar(&dumpCount, "dump-count", 0, "stop dump after N packets (0=unlimited)")
	flag.StringVar(&iface, "iface", "", "interface for dump (required if -dump)")
	flag.Parse()
	if flag.NArg() != 1 { fmt.Printf("usage: sudo %s [options] <target-ip>\n", os.Args[0]); flag.PrintDefaults(); os.Exit(1) }
	dst := net.ParseIP(flag.Arg(0)).To4(); if dst == nil { log.Fatal("invalid IPv4") }
	c, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0"); if err != nil { log.Fatalf("ListenPacket: %v", err) }
	defer c.Close()

	var stopDump func()
	if dump {
		if iface == "" { log.Fatal("-iface required when using -dump") }
		ctx, cancel := context.WithCancel(context.Background())
		cancelFn, err := dpcap.StartPacketDump(ctx, dpcap.DumperConfig{Iface: iface, Filter: "icmp", MaxPackets: dumpCount})
		if err != nil { log.Printf("dump start failed: %v", err); cancel() } else { stopDump = func(){ cancel(); cancelFn() } }
	}
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Code:0, Body:&icmp.Echo{ID: os.Getpid() & 0xffff, Seq:1, Data: []byte("hello from workspace icmp")}}
	b, err := msg.Marshal(nil); if err != nil { log.Fatal(err) }
	start := time.Now(); _ = c.SetDeadline(time.Now().Add(2*time.Second))
	if _, err = c.WriteTo(b, &net.IPAddr{IP: dst}); err != nil { log.Fatalf("WriteTo: %v", err) }
	reply := make([]byte, 1500)
	n, peer, err := c.ReadFrom(reply); if err != nil { log.Fatalf("ReadFrom: %v", err) }
	rtt := time.Since(start)
	rm, err := icmp.ParseMessage(1, reply[:n]); if err != nil { log.Fatalf("ParseMessage: %v", err) }
	if rm.Type == ipv4.ICMPTypeEchoReply { fmt.Printf("ICMP echo reply from %v rtt=%v\n", peer, rtt) } else { fmt.Printf("got %+v from %v\n", rm, peer) }
	if stopDump != nil { stopDump() }
}
