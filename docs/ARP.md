# ARP (Address Resolution Protocol)

ARP resolves an IPv4 address to a MAC address within a broadcast / layer-2 domain.

## Frame Structure
Ethernet Header | ARP Payload
- ARP payload includes: HW type, Proto type, HW size, Proto size, Op (request/reply), Sender MAC/IP, Target MAC/IP.

## Labs
Command: `l2l3/cmd/arp`

Flags:
- `-dump` enables packet summary capture (uses pcap helper)
- `-dump-count` limit number of captured packets

Example:
```bash
sudo go run . -dump -dump-count 5 eth0 192.168.0.10
```

## Verification
`tcpdump -i eth0 arp` and observe who-has / is-at pairs.
