package main

// Derived from Network.md L2 ARP example, with shared helper moved to domain/netutil.

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"example.com/network/domain/netutil"
	dpcap "example.com/network/domain/pcap"
)

func main() {
	var dump bool
	var dumpCount int
	flag.BoolVar(&dump, "dump", false, "enable live packet dump")
	flag.IntVar(&dumpCount, "dump-count", 0, "stop dump after N packets (0=unlimited)")
	flag.Usage = func(){ fmt.Fprintf(flag.CommandLine.Output(), "usage: sudo %s [options] -dump? <iface> <target-ip>\n", os.Args[0]); flag.PrintDefaults() }
	flag.Parse()
	if flag.NArg() != 2 { flag.Usage(); os.Exit(1) }
	ifName := flag.Arg(0)
	targetIP := net.ParseIP(flag.Arg(1)).To4()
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
	srcIP, err := netutil.FirstIPv4(iface)
	if err != nil {
		log.Fatal(err)
	}

	handle, err := pcap.OpenLive(ifName, 65536, true, pcap.BlockForever)
	if err != nil { log.Fatal(err) }
	defer handle.Close()

	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: net.HardwareAddr{0xff,0xff,0xff,0xff,0xff,0xff}, EthernetType: layers.EthernetTypeARP}
	arp := &layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, HwAddressSize:6, ProtAddressSize:4, Operation: layers.ARPRequest, SourceHwAddress: []byte(srcMAC), SourceProtAddress: []byte(srcIP), DstHwAddress: []byte{0,0,0,0,0,0}, DstProtAddress: []byte(targetIP)}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths:true}, eth, arp); err != nil { log.Fatal(err) }

	bpf := fmt.Sprintf("arp and ether dst %s", srcMAC.String())
	_ = handle.SetBPFFilter(bpf)

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())

	// optional dump
	var stopDump func()
	if dump {
		ctx, cancel := context.WithCancel(context.Background())
		cancelFn, err := dpcap.StartPacketDump(ctx, dpcap.DumperConfig{Iface: ifName, Filter: "arp", MaxPackets: dumpCount})
		if err != nil { log.Printf("dump start failed: %v", err); cancel() } else { stopDump = func(){ cancel(); cancelFn() } }
	}
	done := make(chan struct{})
	go func(){
		to := time.After(3 * time.Second)
		for {
			select {
			case <-to:
				close(done); return
			case pkt := <-packetSource.Packets():
				if pkt == nil { continue }
				if al := pkt.Layer(layers.LayerTypeARP); al != nil {
					arpL := al.(*layers.ARP)
					if arpL.Operation == layers.ARPReply && net.IP(arpL.SourceProtAddress).Equal(targetIP) {
						fmt.Printf("ARP Reply from %s → MAC %s\n", net.IP(arpL.SourceProtAddress), net.HardwareAddr(arpL.SourceHwAddress))
						close(done); return
					}
				}
			}
		}
	}()

	if err := handle.WritePacketData(buf.Bytes()); err != nil { log.Fatal(err) }
	fmt.Printf("Sent ARP who-has %s tell %s (%s)\n", targetIP, srcIP, srcMAC)
	<-done
	if stopDump != nil { stopDump() }
}
