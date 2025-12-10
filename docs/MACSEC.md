# MACsec (IEEE 802.1AE)

Provides L2 hop-by-hop frame confidentiality/integrity. This lab uses static SAK provisioning (not MKA) for simplicity.

## Command
`l2l3/cmd/macsec`

Flags:
- `-iface` underlying physical interface
- `-peer-mac` peer NIC MAC
- `-sak` AES key (16/24/32 bytes hex). Kernel derives SAK usage per AN.
- `-addr` optional IP to assign on the secure interface
- `-check` preflight only

## Steps Under the Hood
1. Create macsec link (`ip link add link eth0 macsec0 type macsec encrypt on`)
2. Add TX SA (AN=0)
3. Add RX SCI + SA
4. Bring link up, add IP

## Verification
```bash
ip macsec show
ethtool -S macsec0 | grep -E 'InOctets|OutOctets'
tcpdump -i eth0 ether proto 0x88e5
```

## Notes
- Static keys lack rekey; rotate manually for security.
- Each peer must mirror SCI and key configuration.
