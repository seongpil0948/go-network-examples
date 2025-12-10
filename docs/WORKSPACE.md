# Go Workspace & Monorepo Layout

We use Go 1.25 workspaces to link multiple local modules without publishing versions yet.

## Modules
- `domain`: shared libraries (utilities, pcap, security)
- `l2l3`: low-layer examples (ARP/ICMP/IPsec/MACsec)
- `l4apps`: application & control-plane examples (TCP/TLS/BGP)

## Why Separate Modules?
- Clear dependency direction: higher layers depend on lower/shared (`l4apps -> domain`).
- Enables independent versioning later.
- Faster `go list` / isolation of `go mod tidy` noise.

## Adding a New Module
1. `mkdir newmod && cd newmod && go mod init example.com/network/newmod`
2. Add to `go.work` `use` block.
3. Reference others with normal imports (no replace needed because workspace rewrites).

## Releasing
When ready to publish:
- Push each module path to a VCS repo.
- Tag semantic versions (e.g., `v0.1.0`).
- Remove local `replace` directives; run `go get` to pull tagged versions.
