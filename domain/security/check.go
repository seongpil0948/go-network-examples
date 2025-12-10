package security

import (
    "errors"
    "fmt"
    "os"
    "os/exec"
    "runtime"
    "strings"
)

// Capability notes: On Linux we can inspect /proc/self/status for CapEff.
// This is a lightweight heuristic (avoids CGO). Not perfect but good enough for preflight hints.

type PreflightResult struct {
    IsRoot      bool
    HasCapNetRaw bool
    HasCapNetAdmin bool
    KernelModules map[string]bool
    Warnings    []string
}

// requiredCaps lists textual names we parse from CapEff (bitmask). We only map needed bits.
var capBit = map[string]int{
    "cap_net_raw": 13,
    "cap_net_admin": 12,
}

func parseCapEff(hexStr string) (uint64, error) {
    var v uint64
    _, err := fmt.Sscanf(hexStr, "%x", &v)
    if err != nil { return 0, err }
    return v, nil
}

func hasCap(bitmask uint64, name string) bool {
    b, ok := capBit[name]
    if !ok { return false }
    return (bitmask & (1 << uint(b))) != 0
}

func Preflight(mods []string) (*PreflightResult, error) {
    res := &PreflightResult{IsRoot: os.Geteuid()==0, KernelModules: map[string]bool{}}
    if runtime.GOOS != "linux" {
        res.Warnings = append(res.Warnings, "Non-Linux OS: capability/module checks skipped")
        return res, nil
    }
    data, err := os.ReadFile("/proc/self/status")
    if err == nil {
        lines := strings.Split(string(data), "\n")
        for _, l := range lines {
            if strings.HasPrefix(l, "CapEff:") {
                fields := strings.Fields(l)
                if len(fields) >= 2 {
                    if bm, e := parseCapEff(fields[1]); e == nil {
                        res.HasCapNetRaw = hasCap(bm, "cap_net_raw")
                        res.HasCapNetAdmin = hasCap(bm, "cap_net_admin")
                    }
                }
                break
            }
        }
    }
    // Check modules
    lsmodOut, err := exec.Command("/sbin/lsmod").Output()
    if err != nil { lsmodOut, _ = exec.Command("lsmod").Output() }
    ls := string(lsmodOut)
    for _, m := range mods {
        if m == "" { continue }
        found := strings.Contains(ls, m)
        res.KernelModules[m] = found
        if !found {
            res.Warnings = append(res.Warnings, fmt.Sprintf("kernel module '%s' not found in lsmod output", m))
        }
    }
    return res, nil
}

func (r *PreflightResult) RequireRaw(reason string) error {
    if r.IsRoot || (r.HasCapNetRaw && r.HasCapNetAdmin) { return nil }
    return errors.New("insufficient privileges for raw operations: need root or cap_net_raw+cap_net_admin ("+reason+")")
}

func (r *PreflightResult) String() string {
    mods := make([]string,0,len(r.KernelModules))
    for k,v := range r.KernelModules { mods = append(mods, fmt.Sprintf("%s=%v", k, v)) }
    return fmt.Sprintf("preflight: root=%v cap_net_raw=%v cap_net_admin=%v modules=[%s] warnings=%v", r.IsRoot, r.HasCapNetRaw, r.HasCapNetAdmin, strings.Join(mods, ","), r.Warnings)
}
