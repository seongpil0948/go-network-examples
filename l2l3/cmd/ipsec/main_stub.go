//go:build !linux

package main

import "fmt"

func main() {
    fmt.Println("ipsec command is only supported on Linux (XFRM). Skipping.")
}
