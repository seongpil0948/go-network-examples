package netutil

import (
	"errors"
	"net"
)

// FirstIPv4 finds the first IPv4 address on an interface.
func FirstIPv4(iface *net.Interface) (net.IP, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if v4 := ipnet.IP.To4(); v4 != nil {
				return v4, nil
			}
		}
	}
	return nil, errors.New("no IPv4 found on interface")
}
