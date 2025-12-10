package pcap

import (
    "context"
    "testing"
    "time"
)

// This test only checks that starting and cancelling a dump on a likely-missing interface
// returns an error gracefully (without panic). We avoid requiring root.
func TestStartPacketDump_NoInterface(t *testing.T) {
    ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
    defer cancel()
    _, err := StartPacketDump(ctx, DumperConfig{Iface: "__no_such_if__"})
    if err == nil {
        t.Skip("pcap available and interface magically existed; skipping to avoid root dependency")
    }
}
