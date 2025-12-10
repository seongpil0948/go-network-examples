package main

import (
	"flag"
	"fmt"
	"log"
	"runtime"
)

func main() {
	if runtime.GOOS != "linux" {
		log.Println("macsec-netlink demo skipped: requires Linux (netlink)")
		return
	}
	iface := flag.String("iface", "eth0", "underlying interface")
	dev := flag.String("dev", "macsec0", "macsec device name")
	flag.Parse()
	// TODO: Use vishvananda/netlink to create MACsec interface directly instead of 'ip' exec.
	fmt.Printf("(stub) would create macsec device %s on %s via netlink\n", *dev, *iface)
}
