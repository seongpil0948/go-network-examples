# IPsec (ESP Transport Mode)

Encrypts/authenticates L3 payloads between two hosts. We program XFRM state/policy (Linux kernel IPsec stack) via `vishvananda/netlink`.

## Key Material
AES-GCM (rfc4106) expects `key || salt` (e.g., 16+4 = 20 bytes) for 128-bit. Use unique keys per direction.

## Command
`l2l3/cmd/ipsec`

Flags:
- `-check` preflight only
- `-local/-peer` IPv4 addresses
- `-spi-out/-spi-in` SPI numbers (hex accepted with 0x prefix)
- `-key-out/-key-in` hex AEAD keys

Example A:
```bash
sudo go run . -local 198.51.100.1 -peer 198.51.100.2 \
  -key-out 00112233445566778899aabbccddeeff1122 \
  -key-in 0102030405060708090a0b0c0d0e0f101112
```
Example B (reverse keys/SPIs): same with addresses swapped.

## Verification
```bash
ip xfrm state
ip xfrm policy
tcpdump -n esp
```

## Common Errors
- `Operation not permitted`: missing caps/root.
- No traffic encapsulated: ensure policies are specific /32; ensure actual traffic matches those IPs.
