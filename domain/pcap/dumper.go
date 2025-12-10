package pcap

import (
    "context"
    "fmt"
    "log"
    "time"

    "github.com/google/gopacket"
    "github.com/google/gopacket/pcap"
)

// DumperConfig holds options for a live capture.
type DumperConfig struct {
    Iface      string        // interface name
    Filter     string        // optional BPF filter
    SnapLen    int           // snapshot length
    Timeout    time.Duration // read timeout
    MaxPackets int           // stop after N packets (0 = unlimited)
}

// StartPacketDump starts a goroutine that captures packets and prints a concise summary.
// It returns a cancel function to stop capture and any error encountered during setup.
func StartPacketDump(ctx context.Context, cfg DumperConfig) (func(), error) {
    if cfg.SnapLen == 0 { cfg.SnapLen = 65535 }
    if cfg.Timeout == 0 { cfg.Timeout = pcap.BlockForever }
    handle, err := pcap.OpenLive(cfg.Iface, int32(cfg.SnapLen), true, cfg.Timeout)
    if err != nil { return nil, err }
    if cfg.Filter != "" {
        if err := handle.SetBPFFilter(cfg.Filter); err != nil {
            log.Printf("warn: set filter failed: %v", err)
        }
    }
    psrc := gopacket.NewPacketSource(handle, handle.LinkType())
    cctx, cancel := context.WithCancel(ctx)
    go func() {
        defer handle.Close()
        count := 0
        for {
            select {
            case <-cctx.Done():
                return
            case pkt := <-psrc.Packets():
                if pkt == nil { continue }
                md := pkt.Metadata()
                ts := md.Timestamp.Format("15:04:05.000")
                fmt.Printf("[dump %s] len=%d layers=", ts, md.CaptureLength)
                for i, l := range pkt.Layers() {
                    if i > 0 { fmt.Print(",") }
                    fmt.Print(l.LayerType())
                }
                fmt.Println()
                count++
                if cfg.MaxPackets > 0 && count >= cfg.MaxPackets {
                    cancel()
                }
            }
        }
    }()
    return cancel, nil
}
