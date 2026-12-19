package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// In the microvm runtime the host side holds the port as a forward into
// the VM from the start, so a listener that is not yet the service is no
// intruder; the check waits for the registration instead of refusing.
func TestMicroVMServiceCheckToleratesTheForward(t *testing.T) {
	p := &openCodeServicePin{Port: 52003, StateDir: t.TempDir()}
	c := serviceCheck{Poll: 5 * time.Millisecond, Window: 50 * time.Millisecond, ForwardedIntoVM: true}
	start := time.Now()
	pid, err := p.verifyService(context.Background(), c)
	if err != nil || pid != 0 {
		t.Fatalf("no registration yet: pid %d, err %v", pid, err)
	}
	if time.Since(start) < c.Window {
		t.Fatal("gave up before the window ended")
	}
}

func TestMicroVMServiceCheckStillRefusesAnotherPort(t *testing.T) {
	p := &openCodeServicePin{Port: 52003, StateDir: t.TempDir()}
	reg := filepath.Join(p.StateDir, "opencode", "service.json")
	os.MkdirAll(filepath.Dir(reg), 0o700)
	os.WriteFile(reg, []byte(`{"port":4096,"password":"x","pid":7}`), 0o600)
	c := serviceCheck{Poll: 5 * time.Millisecond, Window: time.Second, ForwardedIntoVM: true}
	_, err := p.verifyService(context.Background(), c)
	if err == nil || !strings.Contains(err.Error(), "registered port 4096") {
		t.Fatalf("err = %v", err)
	}
}
