# ICMP Echo (Ping)

ICMP operates at Layer 3 providing control/diagnostic messaging. Echo Request/Reply tests reachability and measures RTT.

## Raw Sockets
We open a raw ICMP endpoint using `icmp.ListenPacket("ip4:icmp", "0.0.0.0")` so the kernel only provides the IP header + payload; we craft ICMP body via library.

## Labs
Command: `l2l3/cmd/icmp`

Flags:
- `-dump`/`-dump-count` similar to ARP (needs `-iface` for capture interface)

Example:
```bash
sudo go run . -dump -iface eth0 8.8.8.8
```

## Troubleshooting
- Need root or `cap_net_raw`.
- Firewalls may block outbound or inbound echo.
