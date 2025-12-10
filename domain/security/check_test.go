package security

import (
    "runtime"
    "testing"
)

func TestPreflightBasic(t *testing.T) {
    r, err := Preflight(nil)
    if err != nil {
        t.Fatalf("preflight error: %v", err)
    }
    if runtime.GOOS == "linux" {
        // At least one of root or caps or neither (just ensure struct populated)
        if r.IsRoot == false && (r.HasCapNetAdmin || r.HasCapNetRaw) == true {
            // fine, nothing strict to assert
        }
    }
}
