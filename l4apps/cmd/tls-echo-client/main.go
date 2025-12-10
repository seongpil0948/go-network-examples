package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"os"
)

func main(){
	addr := "127.0.0.1:9443"
	if len(os.Args)>1 { addr = os.Args[1] }
	cfg := &tls.Config{InsecureSkipVerify: true}
	c, err := tls.Dial("tcp", addr, cfg); if err != nil { log.Fatal(err) }
	defer c.Close()
	fmt.Fprintln(c, "hello TLS L4")
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	fmt.Printf("echo: %s", string(buf[:n]))
}
