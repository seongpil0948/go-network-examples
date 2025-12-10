# BGP Demo (Minimal)

The BGP demo starts a local gobgp server, establishes a single eBGP session, and advertises a prefix. The earlier version exposed the gRPC API and streamed table updates, but the embedded server registration was removed due to upstream interface changes. A future enhancement may add a separate gRPC server wrapper.

## Command
`l4apps/cmd/bgp-demo`

Flags:
- `-local/-peer` addresses
- `-local-as/-peer-as` ASNs
- `-prefix` advertised prefix

## Observing Routes
Use another BGP speaker (FRR, ExaBGP, a second gobgp instance) as the peer and inspect its RIB (`show ip bgp` or ExaBGP logs) to confirm the advertised prefix. A future iteration may re-add a gRPC endpoint for external inspection.

## Experiment Ideas
- Withdraw a path: add logic to call `DeletePath` (store path identifier or match attributes).
- Add communities: append `CommunityAttribute` to `Pattrs`.
- Multi-AFI/SAFI: add IPv6 family.
