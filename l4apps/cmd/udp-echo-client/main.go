package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"time"
)

func main() {
	flag.Duration("timeout", 3*time.Second, "read timeout")
	to := flag.Duration("t", 3*time.Second, "alias for -timeout")
	flag.Parse()
	if flag.NArg() < 1 {
		fmt.Printf("usage: %s [options] <addr> [message]\n", flag.CommandLine.Name())
		flag.PrintDefaults()
		return
	}
	addr := flag.Arg(0)
	msg := "hello udp"
	if flag.NArg() > 1 {
		msg = flag.Arg(1)
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(msg)); err != nil {
		log.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(*to))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		log.Fatalf("read: %v", err)
	}
	fmt.Printf("echo: %s\n", string(buf[:n]))
}
