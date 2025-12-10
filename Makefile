GO=go
WORK_PKGS=./domain/... ./l2l3/... ./l4apps/...

.PHONY: all tidy build lint test clean arp icmp ipsec macsec tcp-server tcp-client tls-server tls-client bgp demo udp-server udp-client vxlan macsec-netlink

all: build

build:
	@$(GO) work sync
	@for m in domain l2l3 l4apps; do (cd $$m && $(GO) build ./...); done

mod-tidy:
	@for m in domain l2l3 l4apps; do (cd $$m && $(GO) mod tidy); done

lint:
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint not installed: https://golangci-lint.run/"; exit 1; }
	@golangci-lint run ./...

test:
	@for m in domain l2l3 l4apps; do (cd $$m && $(GO) test ./...); done

arp:
	cd l2l3/cmd/arp && sudo $(GO) run . -dump=false eth0 1.1.1.1

icmp:
	cd l2l3/cmd/icmp && sudo $(GO) run . 8.8.8.8

ipsec:
	cd l2l3/cmd/ipsec && sudo $(GO) run . -local 198.51.100.1 -peer 198.51.100.2 -key-out 00112233445566778899aabbccddeeff1122 -key-in 0102030405060708090a0b0c0d0e0f101112

MACSEC_IFACE ?= eth0
MACSEC_PEER ?= 02:11:22:33:44:55
MACSEC_SAK ?= 00112233445566778899aabbccddeeff
MACSEC_ADDR ?=

macsec:
	@if [ "$(shell uname -s)" != "Linux" ]; then \
		echo "[skip] macsec target requires Linux (got $(shell uname -s))"; \
		echo "      Override vars: MACSEC_IFACE=eth0 MACSEC_PEER=aa:bb:.. MACSEC_SAK=<hex> MACSEC_ADDR=198.51.100.1/24"; \
		exit 0; \
	fi
	cd l2l3/cmd/macsec && sudo $(GO) run . -iface $(MACSEC_IFACE) -peer-mac $(MACSEC_PEER) -sak $(MACSEC_SAK) $(if $(MACSEC_ADDR),-addr $(MACSEC_ADDR),)

tcp-server:
	cd l4apps/cmd/tcp-echo-server && $(GO) run .

tcp-client:
	cd l4apps/cmd/tcp-echo-client && $(GO) run . 127.0.0.1:9000

tls-server:
	cd l4apps/cmd/tls-echo-server && $(GO) run .

tls-client:
	cd l4apps/cmd/tls-echo-client && $(GO) run . 127.0.0.1:9443

bgp:
	cd l4apps/cmd/bgp-demo && $(GO) run .

udp-server:
	cd l4apps/cmd/udp-echo-server && $(GO) run .

udp-client:
	cd l4apps/cmd/udp-echo-client && $(GO) run . 127.0.0.1:9100

vxlan:
	cd l2l3/cmd/vxlan && sudo $(GO) run .

macsec-netlink:
	cd l2l3/cmd/macsec-netlink && sudo $(GO) run .

clean:
	rm -rf **/bin
