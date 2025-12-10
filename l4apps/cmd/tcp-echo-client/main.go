package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
)

func main(){
	if len(os.Args)!=2 { fmt.Printf("usage: %s <addr:port>\n", os.Args[0]); os.Exit(1) }
	addr := os.Args[1]
	c, err := net.Dial("tcp", addr); if err != nil { log.Fatal(err) }
	defer c.Close()
	fmt.Fprintln(c, "hello L4 TCP")
	reply, _ := bufio.NewReader(c).ReadString('\n')
	fmt.Printf("echo reply: %s", reply)
}
