package main

// Adapted from BGP1.md gobgp example

import (
	"context"
	"flag"
	"fmt"
	"log"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgp "github.com/osrg/gobgp/v3/pkg/server"
	"google.golang.org/protobuf/types/known/anypb"
)

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	var localAddr string
	var peerAddr string
	var prefix string
	var localAs uint
	var peerAs uint
	flag.StringVar(&localAddr, "local", "192.0.2.1", "local BGP address")
	flag.StringVar(&peerAddr, "peer", "192.0.2.2", "peer BGP address")
	flag.StringVar(&prefix, "prefix", "203.0.113.0/24", "prefix to advertise")
	flag.UintVar(&localAs, "local-as", 65050, "local ASN")
	flag.UintVar(&peerAs, "peer-as", 65060, "peer ASN")
	flag.Parse()

	s := gobgp.NewBgpServer()
	go s.Serve()
	ctx := context.Background()
	must(s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{Asn: uint32(localAs), RouterId: "10.255.255.1"}}))
	must(s.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{Conf: &api.PeerConf{NeighborAddress: peerAddr, PeerAsn: uint32(peerAs)}, Transport: &api.Transport{LocalAddress: localAddr}}}))

	time.Sleep(2 * time.Second)

	// Advertise prefix
	var pfx string
	var plen uint32
	fmt.Sscanf(prefix, "%[^/]/%d", &pfx, &plen)
	nlri, _ := anypb.New(&api.IPAddressPrefix{Prefix: pfx, PrefixLen: uint32(plen)})
	nh, _ := anypb.New(&api.NextHopAttribute{NextHop: localAddr})
	origin, _ := anypb.New(&api.OriginAttribute{Origin: 0})
	path := &api.Path{Family: &api.Family{Afi: api.Family_AFI_IP, Safi: api.Family_SAFI_UNICAST}, Nlri: nlri, Pattrs: []*anypb.Any{nh, origin}}
	_, err := s.AddPath(ctx, &api.AddPathRequest{TableType: api.TableType_GLOBAL, Path: path})
	must(err)
	log.Printf("Advertised %s to %s", prefix, peerAddr)

	// Keep process alive
	select {}
}
