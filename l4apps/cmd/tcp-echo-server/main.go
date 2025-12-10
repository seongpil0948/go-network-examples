package main

import (
	"io"
	"log"
	"net"
)

func main(){
	ln, err := net.Listen("tcp", ":9000"); if err != nil { log.Fatal(err) }
	log.Println("TCP echo server listening on :9000")
	for { c, err := ln.Accept(); if err != nil { log.Println("accept:", err); continue }; go func(conn net.Conn){ defer conn.Close(); io.Copy(conn, conn) }(c) }
}
