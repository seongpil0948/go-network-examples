package netutil

import (
    "net"
    "testing"
)

func TestFirstIPv4Loopback(t *testing.T) {
    ifi, err := net.InterfaceByName("lo")
    if err != nil {
        t.Skip("no loopback interface accessible:", err)
    }
    ip, err := FirstIPv4(ifi)
    if err != nil {
        t.Fatalf("expected IPv4 on loopback: %v", err)
    }
    if ip == nil || ip.To4() == nil {
        t.Fatalf("loopback IPv4 not found, got %v", ip)
    }
}
