//go:build selfupdate_faults

package firewall

// The swap kill matrix: a clean firewall step of each scenario under
// DMG_FAULT_TRACE lists the swap checkpoints (FW.*) it passes. Then, for
// each checkpoint and each action (kill, err, panic, hang), one step runs
// as a subprocess with that fault, and clean steps follow. The firewall is
// never lost (there is always an exe or a .old to go back to), and the
// install converges within cleanSteps: the new build installed and
// running, or, when its install fails, the previous one back and running,
// with no .next or .old left. The fake service's state is shared through a
// file so it survives a killed step.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/faultinject"
	"github.com/step-security/dev-machine-guard/internal/proctest"
)

const (
	envSwapRoot     = "DMG_FW_SWAP_ROOT"
	swapCleanSteps  = 3
	swapServiceFile = "service.json"
)

type swapScenario struct {
	name  string
	setup func(h *harness)
	// want is the converged installed version, "" for none.
	want string
}

func swapScenarios() []swapScenario {
	return []swapScenario{
		{"upgrade", func(h *harness) {
			h.installed("0.1.0", "41")
			h.bundle(0, "0.2.0", "42", false)
		}, "0.2.0 (42)"},
		{"upgrade whose install fails", func(h *harness) {
			h.installed("0.1.0", "41")
			h.bundle(0, "0.2.0", "42", true)
		}, "0.1.0 (41)"},
		{"fresh install", func(h *harness) {
			h.bundle(0, "0.2.0", "42", false)
		}, "0.2.0 (42)"},
	}
}

// load reads the state saved in persist, if any.
func (s *fakeService) load() {
	var st fakeServiceState
	if b, err := os.ReadFile(s.persist); err == nil && json.Unmarshal(b, &st) == nil {
		s.exists, s.running, s.stopped, s.binPath = st.Exists, st.Running, st.Stopped, st.BinPath
	}
}

// swapHarness is a harness on root whose service state lives in a file.
func swapHarness(t *testing.T, root string) *harness {
	h := newHarnessAt(t, testEndpoint, root)
	h.m.WantInstall = true
	h.svc.persist = filepath.Join(root, swapServiceFile)
	h.svc.load()
	return h
}

// TestFirewallSwapChild is one firewall step on DMG_FW_SWAP_ROOT, run as a
// subprocess by the matrix (it skips otherwise).
func TestFirewallSwapChild(t *testing.T) {
	root := os.Getenv(envSwapRoot)
	if root == "" {
		t.Skip("subprocess helper of TestFirewallSwapKillMatrix")
	}
	proctest.Guard()
	h := swapHarness(t, root)
	fmt.Printf("outcome %s\n", h.m.Reconcile(t.Context()))
}

// swapStep runs one child step with fault ("" = clean); hang is killed once
// the trace shows it.
func swapStep(t *testing.T, root, fault, trace string) (exit int, out string) {
	t.Helper()
	if err := faultinject.Validate(fault); err != nil {
		t.Fatalf("bad fault %q: %v", fault, err)
	}
	cmd := proctest.Command(t, os.Args[0], "-test.run=^TestFirewallSwapChild$", "-test.v")
	cmd.Env = append(cmd.Env, envSwapRoot+"="+root, "DMG_FAULT="+fault, "DMG_FAULT_TRACE="+trace)
	var b strings.Builder
	cmd.Stdout, cmd.Stderr = &b, &b
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	hangAt, hang := strings.CutSuffix(fault, ":hang")
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	deadline := time.After(2 * time.Minute)
	for {
		select {
		case <-done:
			return cmd.ProcessState.ExitCode(), b.String()
		case <-poll.C:
			if hang && slices.Contains(readSwapTrace(trace), hangAt) {
				_ = cmd.Process.Kill()
				hang = false
			}
		case <-deadline:
			_ = cmd.Process.Kill()
			t.Fatalf("step fault=%q did not finish:\n%s", fault, b.String())
		}
	}
}

func readSwapTrace(path string) []string {
	f, err := os.Open(path) // #nosec G304 -- test temp file
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

func swapCheckpoints(t *testing.T, sc swapScenario) []string {
	t.Helper()
	root := t.TempDir()
	sc.setup(swapHarness(t, root))
	trace := filepath.Join(t.TempDir(), "trace")
	if code, out := swapStep(t, root, "", trace); code != 0 {
		t.Fatalf("clean %s step exit %d:\n%s", sc.name, code, out)
	}
	var cps []string
	for _, cp := range readSwapTrace(trace) {
		if strings.HasPrefix(cp, "FW.") && !slices.Contains(cps, cp) {
			cps = append(cps, cp)
		}
	}
	if len(cps) == 0 {
		t.Fatalf("clean %s step passed no swap checkpoint", sc.name)
	}
	return cps
}

func TestFirewallSwapKillMatrix(t *testing.T) {
	for _, sc := range swapScenarios() {
		cps := swapCheckpoints(t, sc)
		t.Logf("%s: checkpoints %v", sc.name, cps)
		for _, cp := range cps {
			for _, action := range []string{"kill", "err", "panic", "hang"} {
				t.Run(fmt.Sprintf("%s/%s/%s", sc.name, cp, action), func(t *testing.T) {
					t.Parallel()
					runSwapFault(t, sc, cp+":"+action)
				})
			}
		}
	}
}

func runSwapFault(t *testing.T, sc swapScenario, fault string) {
	root := t.TempDir()
	h := swapHarness(t, root)
	sc.setup(h)
	h.svc.mu.Lock()
	h.svc.savedLocked()
	h.svc.mu.Unlock()
	hadFirewall := fileExists(h.m.exe())
	var logs []string
	trace := filepath.Join(t.TempDir(), "trace")
	code, out := swapStep(t, root, fault, trace)
	logs = append(logs, fmt.Sprintf("--- fault %s exit %d\n%s", fault, code, out))
	dump := func() {
		for _, l := range logs {
			t.Log(l)
		}
	}
	cp := fault[:strings.LastIndexByte(fault, ':')]
	if !slices.Contains(readSwapTrace(trace), cp) {
		dump()
		t.Fatalf("fault %s never reached its checkpoint", fault)
	}
	if strings.HasSuffix(fault, ":kill") && code != 137 {
		dump()
		t.Fatalf("kill: exit %d, want 137", code)
	}
	// Never lost: an installed firewall always has its exe or a .old.
	exe := h.m.exe()
	if hadFirewall && !fileExists(exe) && !fileExists(exe+".old") {
		dump()
		t.Fatalf("the installed firewall is gone after %s", fault)
	}
	for i := 0; i < swapCleanSteps; i++ {
		code, out := swapStep(t, root, "", filepath.Join(t.TempDir(), "trace"))
		logs = append(logs, fmt.Sprintf("--- clean step %d exit %d\n%s", i, code, out))
		if code != 0 {
			dump()
			t.Fatalf("clean step %d exit %d", i, code)
		}
		c := swapHarness(t, root)
		if c.installedVersion() == sc.want && c.m.serviceCurrent() &&
			!fileExists(exe+".old") && !fileExists(exe+".next") {
			entries, _ := os.ReadDir(c.m.StateDir)
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), "fw-staging-") {
					dump()
					t.Fatalf("staging dir %s left behind", e.Name())
				}
			}
			return
		}
	}
	dump()
	c := swapHarness(t, root)
	t.Fatalf("not converged after %s: installed %q (want %q), service current %v, .old %v, .next %v",
		fault, c.installedVersion(), sc.want, c.m.serviceCurrent(), fileExists(exe+".old"), fileExists(exe+".next"))
}
