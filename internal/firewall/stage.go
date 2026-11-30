package firewall

import (
	"archive/zip"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/step-security/dev-machine-guard/internal/fwpath"
	"github.com/step-security/dev-machine-guard/internal/updatestate"
)

// exeVersion is what `<exe> version --json` prints.
type exeVersion struct {
	Version string `json:"version"`
	Build   string `json:"build"`
}

func (v *exeVersion) String() string {
	if v == nil {
		return "unknown"
	}
	return fmt.Sprintf("%s (%s)", v.Version, v.Build)
}

// compareFirewall orders two firewall builds: by version (x.y.z, then a
// prerelease before its release, prereleases in string order), then by
// build number. ok is false when either cannot be read that way.
func compareFirewall(a, b *exeVersion) (c int, ok bool) {
	pa, oka := parseFirewallVersion(a)
	pb, okb := parseFirewallVersion(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if c := cmp.Compare(pa.core[i], pb.core[i]); c != 0 {
			return c, true
		}
	}
	switch {
	case pa.pre == pb.pre:
	case pa.pre == "":
		return 1, true
	case pb.pre == "":
		return -1, true
	default:
		return strings.Compare(pa.pre, pb.pre), true
	}
	return cmp.Compare(pa.build, pb.build), true
}

type firewallVersion struct {
	core  [3]uint64
	pre   string
	build uint64
}

func parseFirewallVersion(v *exeVersion) (firewallVersion, bool) {
	var p firewallVersion
	if v == nil {
		return p, false
	}
	core, pre, _ := strings.Cut(v.Version, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return p, false
	}
	for i, s := range parts {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return p, false
		}
		p.core[i] = n
	}
	b, err := strconv.ParseUint(v.Build, 10, 64)
	if err != nil {
		return p, false
	}
	p.pre, p.build = pre, b
	return p, true
}

// exeVersionOf runs `<path> version --json`; nil when the exe is missing or
// cannot say (a build from before --json).
func (m *Manager) exeVersionOf(ctx context.Context, path string) *exeVersion {
	if !fileExists(path) {
		return nil
	}
	stdout, _, code, err := m.Sys.Run(ctx, exeVersionTimeout, path, "version", "--json")
	if err != nil || code != 0 {
		return nil
	}
	var v exeVersion
	if json.Unmarshal([]byte(strings.TrimSpace(stdout)), &v) != nil {
		return nil
	}
	v.Version, v.Build = strings.TrimSpace(v.Version), strings.TrimSpace(v.Build)
	if v.Version == "" || v.Build == "" {
		return nil
	}
	return &v
}

// checkSignedChecksum verifies signed (base64 of the armored SSH signature,
// or the armor itself) over checksum with the release key, reporting a
// failure under key with what naming the file.
func (m *Manager) checkSignedChecksum(ctx context.Context, checksum, signed, what, key string) bool {
	signed = strings.TrimSpace(signed)
	if !strings.HasPrefix(signed, "-----BEGIN") {
		decoded, err := base64.StdEncoding.DecodeString(signed)
		if err != nil || len(decoded) == 0 {
			msg := fmt.Sprintf("Failed to base64-decode signed_checksum for %s", what)
			m.Logf("firewall: %s", msg)
			m.fail(ctx, CodeSignatureDecodeFailed, key, msg)
			return false
		}
	}
	if err := m.verifyChecksum(checksum, []byte(signed)); err != nil {
		msg := fmt.Sprintf("Checksum signature verification failed for %s: %v", what, err)
		m.Logf("firewall: %s; not installing", msg)
		m.fail(ctx, CodeSignatureInvalid, key, msg)
		return false
	}
	return true
}

// stageBundle verifies the bundled zip (a copy of it, so the file checked is
// the file unpacked) the way a download is verified, with no network: its
// sha256 against the .sha256 beside it when present, the .sha256.sig beside
// it with the release key (required), the zip shape, the Authenticode
// publisher and the exe's version --json. It returns the staged exe, the
// private staging dir (the caller removes it) and the version the exe
// reports.
func (m *Manager) stageBundle(ctx context.Context, zip, key string) (exe, dir string, v *exeVersion, ok bool) {
	dir, err := os.MkdirTemp(m.StateDir, "fw-staging-")
	if err != nil {
		msg := fmt.Sprintf("Failed to create a staging dir: %v", err)
		m.Logf("firewall: %s", msg)
		m.fail(ctx, CodeMktempFailed, key, msg)
		return "", "", nil, false
	}
	staged := filepath.Join(dir, updatestate.FirewallZipFile)
	if err := copyFile(zip, staged); err != nil {
		msg := fmt.Sprintf("Failed to copy %s to the staging dir: %v", zip, err)
		m.Logf("firewall: %s", msg)
		m.fail(ctx, CodeMktempFailed, key, msg)
		return "", dir, nil, false
	}
	sum, err := updatestate.FileSHA256(staged)
	if err != nil || sum != key {
		msg := fmt.Sprintf("%s changed while it was staged", zip)
		m.Logf("firewall: %s", msg)
		m.fail(ctx, CodeChecksumMismatch, key, msg)
		return "", dir, nil, false
	}
	src := filepath.Dir(zip)
	if b, err := os.ReadFile(filepath.Join(src, updatestate.FirewallSumFile)); err == nil { // #nosec G304 -- MSI/updater-owned dir
		if want := strings.ToLower(strings.TrimSpace(string(b))); want != sum {
			msg := fmt.Sprintf("%s sha256 %s does not match %s (%s)", zip, sum, updatestate.FirewallSumFile, want)
			m.Logf("firewall: %s", msg)
			m.fail(ctx, CodeChecksumMismatch, key, msg)
			return "", dir, nil, false
		}
	}
	if testFirewallUnsigned() {
		m.Logf("firewall: WARNING: test-key build with DMG_TEST_FIREWALL_UNSIGNED=1: skipping the signed-checksum check of %s", zip)
	} else {
		sig, err := os.ReadFile(filepath.Join(src, updatestate.FirewallSigFile)) // #nosec G304 -- MSI/updater-owned dir
		if err != nil || len(strings.TrimSpace(string(sig))) == 0 {
			msg := fmt.Sprintf("No signed checksum (%s) beside %s", updatestate.FirewallSigFile, zip)
			m.Logf("firewall: %s; not installing", msg)
			m.fail(ctx, CodeSignatureInvalid, key, msg)
			return "", dir, nil, false
		}
		if !m.checkSignedChecksum(ctx, sum, string(sig), zip, key) {
			return "", dir, nil, false
		}
	}
	exe = filepath.Join(dir, "unpacked", fwpath.ExeName)
	if err := unpackExe(staged, exe); err != nil {
		msg := fmt.Sprintf("%s: %v", zip, err)
		m.Logf("firewall: failed to unpack the on-device firewall: %s", msg)
		m.fail(ctx, CodeUnpackFailed, key, msg)
		return "", dir, nil, false
	}
	if testFirewallUnsigned() {
		m.Logf("firewall: WARNING: test-key build with DMG_TEST_FIREWALL_UNSIGNED=1: skipping the Authenticode check of %s", zip)
	} else if err := m.Sys.VerifyPublisher(exe, m.SelfExe); err != nil {
		msg := fmt.Sprintf("On-device firewall in %s: %v", zip, err)
		m.Logf("firewall: Authenticode check failed: %s", msg)
		m.fail(ctx, CodeAuthenticodeFailed, key, msg)
		return "", dir, nil, false
	}
	v = m.exeVersionOf(ctx, exe)
	if v == nil {
		msg := fmt.Sprintf("The on-device firewall in %s does not report its version (version --json)", zip)
		m.Logf("firewall: %s", msg)
		m.fail(ctx, CodeBuildMismatch, key, msg)
		return "", dir, nil, false
	}
	m.Logf("firewall: on-device firewall %s in %s verified", v, zip)
	return exe, dir, v, true
}

// zipExeSHA256 is the sha256 of the firewall exe inside a well-formed
// package zip (one entry, the exe), read without unpacking it.
func zipExeSHA256(zipPath string) (string, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", err
	}
	defer zr.Close()
	if len(zr.File) != 1 || zr.File[0].Name != fwpath.ExeName || zr.File[0].UncompressedSize64 > maxPackageBytes {
		return "", errors.New("not a firewall package zip")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(rc, maxPackageBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unpackExe extracts the package's one entry, the firewall exe at the zip's
// root, to dst. Any other shape (more entries, a folder, another name, a
// link, an oversized file) is refused.
func unpackExe(zipPath, dst string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	if len(zr.File) != 1 {
		return fmt.Errorf("the zip holds %d entries; want only %s at its root", len(zr.File), fwpath.ExeName)
	}
	f := zr.File[0]
	if f.Name != fwpath.ExeName || !f.Mode().IsRegular() {
		return fmt.Errorf("the zip holds %q; want only %s at its root", f.Name, fwpath.ExeName)
	}
	if f.UncompressedSize64 > maxPackageBytes {
		return fmt.Errorf("%s exceeds the size limit", fwpath.ExeName)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700) // #nosec G302 G304 -- an exe in our private staging dir
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(rc, maxPackageBytes+1))
	closeErr := out.Close()
	switch {
	case copyErr != nil:
		return copyErr
	case n > maxPackageBytes:
		return fmt.Errorf("%s exceeds the size limit", fwpath.ExeName)
	}
	return closeErr
}
