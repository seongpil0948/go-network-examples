module example.com/network/l2l3

go 1.25.0

require (
	example.com/network/domain v0.0.0
	github.com/google/gopacket v1.1.19
	github.com/vishvananda/netlink v1.2.1-beta.2
	golang.org/x/net v0.27.0
	golang.org/x/sys v0.22.0
)

require github.com/vishvananda/netns v0.0.4 // indirect

replace example.com/network/domain => ../domain
