# TLS Echo

Application layer encryption (L4+). The server generates a self-signed certificate at runtime.

## Commands
- Server: `l4apps/cmd/tls-echo-server`
- Client: `l4apps/cmd/tls-echo-client`

Client uses `InsecureSkipVerify` for demo; in production provide CA roots or pin certificates.

## Verification
Capture with `tcpdump -i lo -n port 9443` and observe TLS records (no visible plaintext payload lines).

## Extensions to Try
- mTLS: add `ClientAuth: tls.RequireAndVerifyClientCert`
- ALPN: set `NextProtos` in `tls.Config`
- Session resumption: enable `ClientSessionCache` on client
