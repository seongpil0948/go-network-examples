package main

import (
	"flag"
	"fmt"
	"log"
	"runtime"
)

func main() {
	if runtime.GOOS != "linux" {
		log.Println("vxlan demo skipped: requires Linux (netlink)")
		return
	}
	vni := flag.Int("vni", 42, "VXLAN Network Identifier")
	dev := flag.String("dev", "vxlan0", "device name")
	flag.Parse()
	// TODO: implement netlink vxlan device create using vishvananda/netlink
	fmt.Printf("(stub) would create %s with VNI %d here\n", *dev, *vni)
}
