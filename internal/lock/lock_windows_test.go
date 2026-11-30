//go:build windows

package lock

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// testLockTarget returns a per-test mutex name so tests never contend with a
// real agent run on the same machine.
func testLockTarget(t *testing.T) string {
	return fmt.Sprintf("StepSecurityDevMachineGuardTest-%d", time.Now().UnixNano())
}

// mutexDACL is the SDDL of the DACL on Global\<name>.
func mutexDACL(t *testing.T, name string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(`Global\`+name, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("reading the DACL of Global\\%s: %v", name, err)
	}
	return sd.String()
}

// AcquireNamed's mutex (the on-device firewall's) is open to SYSTEM and
// Administrators only, so a standard user cannot take it and block the
// installs it serializes; the scan instance mutex stays open to everyone.
func TestAcquireNamedDACL(t *testing.T) {
	name := testLockTarget(t) + "-named"
	l, err := AcquireNamed(name)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	dacl := mutexDACL(t, name)
	if strings.Contains(dacl, ";WD)") || strings.Contains(dacl, ";BU)") || strings.Contains(dacl, ";AU)") || strings.Contains(dacl, ";IU)") {
		t.Errorf("named mutex DACL %q grants non-admin accounts", dacl)
	}
	if !strings.Contains(dacl, ";SY)") || !strings.Contains(dacl, ";BA)") || !strings.Contains(dacl, "D:P") {
		t.Errorf("named mutex DACL %q: want protected, SYSTEM and Administrators", dacl)
	}

	inst := testLockTarget(t) + "-instance"
	release, err := acquireTarget(inst)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if d := mutexDACL(t, inst); !strings.Contains(d, ";WD)") {
		t.Errorf("instance mutex DACL %q lost its Everyone wait access", d)
	}
}
