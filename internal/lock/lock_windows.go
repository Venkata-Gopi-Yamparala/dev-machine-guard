//go:build windows

package lock

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var mutexName = "StepSecurityDevMachineGuard"

func setLockTarget(name string) (old string) { old, mutexName = mutexName, name; return old }

func lockTarget() string { return mutexName }

// mutexSDDL lets any account (Everyone) wait on and release the mutex, so
// SYSTEM, admin and user runs exclude each other; SYSTEM and Administrators
// keep full control.
const mutexSDDL = "D:(A;;0x100001;;;WD)(A;;GA;;;SY)(A;;GA;;;BA)"

// namedMutexSDDL is AcquireNamed's: only SYSTEM and Administrators, so a
// standard user cannot open the mutex and hold it to block the installs it
// serializes. Protected (P): nothing is inherited.
const namedMutexSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// mutexAccess is what we need: SYNCHRONIZE to wait, MUTEX_MODIFY_STATE to release.
const mutexAccess = windows.SYNCHRONIZE | windows.MUTEX_MODIFY_STATE

// acquire owns the mutex on a dedicated OS thread: mutex ownership is
// per-thread, and goroutines migrate, so the wait and ReleaseMutex must both
// run on the same locked thread.
func acquire() (func(), error) { return acquireTarget(mutexName) }

// acquireTarget takes the named mutex with the default (any account may
// wait on it) DACL; it never reads or writes the package-level target, so
// callers may lock other targets concurrently.
func acquireTarget(name string) (func(), error) { return acquireMutex(name, mutexSDDL, true) }

// acquireMutex takes the named mutex, created with sddl. localFallback
// allows the session-local namespace when Global\ is unavailable.
func acquireMutex(name, sddl string, localFallback bool) (func(), error) {
	res := make(chan error, 1)
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		// Never unlocked: the thread exits with this goroutine.
		runtime.LockOSThread()
		defer close(done)
		h, err := openMutex(name, sddl, localFallback)
		if err != nil {
			res <- err
			return
		}
		defer func() { _ = windows.CloseHandle(h) }()
		ev, err := windows.WaitForSingleObject(h, 0)
		switch {
		case ev == windows.WAIT_OBJECT_0, ev == windows.WAIT_ABANDONED:
			// Abandoned = previous holder died; we own it now.
		case ev == uint32(windows.WAIT_TIMEOUT):
			res <- fmt.Errorf("%w (mutex %s)", ErrHeld, name)
			return
		default:
			res <- fmt.Errorf("waiting on mutex %s: %w", name, err)
			return
		}
		res <- nil
		<-release
		_ = windows.ReleaseMutex(h)
	}()
	if err := <-res; err != nil {
		return nil, err
	}
	return func() {
		close(release)
		<-done
	}, nil
}

// openMutex creates or opens the machine-wide mutex, falling back to the
// session-local namespace when Global\ is unavailable and localFallback.
func openMutex(name, sddl string, localFallback bool) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, fmt.Errorf("building mutex security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))

	h, gErr := createMutex(sa, `Global\`+name)
	if gErr == nil {
		return h, nil
	}
	if !localFallback {
		return 0, fmt.Errorf("creating mutex Global\\%s: %w", name, gErr)
	}
	h, lErr := createMutex(sa, `Local\`+name)
	if lErr != nil {
		return 0, fmt.Errorf("creating mutex (Global: %v): %w", gErr, lErr)
	}
	fmt.Fprintf(os.Stderr, "[warn] instance lock: Global mutex unavailable (%v); using session-local mutex\n", gErr)
	return h, nil
}

func createMutex(sa *windows.SecurityAttributes, name string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutexEx(sa, p, 0, mutexAccess)
	if h != 0 && (err == nil || errors.Is(err, windows.ERROR_ALREADY_EXISTS)) {
		return h, nil
	}
	if err == nil {
		err = errors.New("CreateMutexEx returned no handle")
	}
	return 0, err
}

// AcquireNamed takes the machine-wide mutex Global\<name> without blocking;
// it returns an error wrapping ErrHeld while another process holds it. For
// locks shared with other StepSecurity installers by name, such as the
// on-device firewall's (the PowerShell loader opens the same mutex), which
// only SYSTEM and administrators take: the mutex is created with
// namedMutexSDDL, and never falls back to a session-local one (that would
// not exclude other sessions). Only Windows callers use it, so it has no
// Unix counterpart.
func AcquireNamed(name string) (*Lock, error) {
	release, err := acquireMutex(name, namedMutexSDDL, false)
	if err != nil {
		return nil, err
	}
	return &Lock{release: release}, nil
}
