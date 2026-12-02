package firewall

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
)

// A swap cut off between its renames (the exe moved to .old, the new one
// not yet in) or during the new exe's install leaves .old as the last exe
// whose install completed. The next tick keeps it: an upgrade whose
// install fails then still rolls back to it, and the firewall is never
// lost.
func TestReconcile_InterruptedSwapKeepsPrevious(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(h *harness)
	}{
		{"cut off between the renames", func(h *harness) {
			must(t, os.Rename(h.m.exe(), h.m.exe()+".old"))
			must(t, os.WriteFile(h.m.exe()+".next", exeContent("0.2.0", "42", true), 0o755))
		}},
		{"cut off during the new install", func(h *harness) {
			must(t, os.Rename(h.m.exe(), h.m.exe()+".old"))
			must(t, os.WriteFile(h.m.exe(), exeContent("0.2.0", "42", true), 0o755))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			h.installed("0.1.0", "41")
			h.svc.running, h.svc.stopped = false, true
			tc.setup(h)
			h.bundle(0, "0.2.0", "42", true) // its install fails
			if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
				t.Fatalf("Reconcile = %s", got)
			}
			h.wantReports(CodeServiceInstallFailed)
			if !strings.Contains(h.reports[0], "previous version restored") {
				t.Errorf("report %q, want the previous version restored", h.reports[0])
			}
			if v := h.installedVersion(); v != "0.1.0 (41)" || !h.m.serviceCurrent() {
				t.Errorf("installed %q, service %+v: want 0.1.0 back and running", v, h.svc)
			}
			for _, f := range []string{".old", ".next"} {
				if fileExists(h.m.exe() + f) {
					t.Errorf("%s left behind", f)
				}
			}
		})
	}
}

// An uninstall that finds a swap cut off between its renames puts .old back
// first, so the firewall's own `uninstall` runs.
func TestUninstall_InterruptedSwapRunsOwnUninstall(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.installed("0.1.0", "41")
	must(t, os.Rename(h.m.exe(), h.m.exe()+".old"))
	if left := h.uninstall(); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	if !slices.ContainsFunc(h.runs, func(r string) bool { return strings.HasSuffix(r, " uninstall") }) {
		t.Errorf("the firewall's own uninstall did not run: %v", h.runs)
	}
}

// A .old left beside a running, confirmed exe (its best-effort removal
// failed) is dropped, so a later failed upgrade never rolls back to it.
func TestReconcile_DropsStaleOld(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.bundle(0, "0.2.0", "42", false)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s", got)
	}
	must(t, os.WriteFile(h.m.exe()+".old", exeContent("0.0.9", "1", false), 0o755))
	m := *h.m
	if got := m.Reconcile(context.Background()); got != OutcomeUpToDate {
		t.Fatalf("Reconcile = %s", got)
	}
	if fileExists(h.m.exe() + ".old") {
		t.Error("stale .old kept beside the running exe")
	}
}
