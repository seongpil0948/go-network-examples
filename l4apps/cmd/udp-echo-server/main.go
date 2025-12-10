package main

import (
	"flag"
	"log"
	"net"
)

func main() {
	addr := flag.String("listen", ":9100", "UDP listen address")
	flag.Parse()
	pc, err := net.ListenPacket("udp", *addr)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer pc.Close()
	log.Printf("UDP echo server listening on %s", *addr)
	buf := make([]byte, 2048)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			log.Printf("read: %v", err)
			continue
		}
		data := append([]byte{}, buf[:n]...)
		log.Printf("recv %dB from %s: %q", n, remote, string(data))
		if _, err := pc.WriteTo(data, remote); err != nil {
			log.Printf("write: %v", err)
		}
	}
}
