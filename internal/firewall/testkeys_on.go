//go:build selfupdate_testkeys

package firewall

import "os"

// Test-key builds only (build tag selfupdate_testkeys, never a release):
// DMG_TEST_FIREWALL_UNSIGNED=1 accepts a bundled firewall zip that carries
// no signed checksum and an exe with no Authenticode signature, for
// end-to-end tests that bake an unsigned firewall build into a test-key MSI.
// The sha256, the zip shape and the version the exe reports are still
// checked. The firewall is never downloaded, in any build.
//
// Release builds use testkeys_off.go.

// testkeysBuild reports a selfupdate_testkeys build.
const testkeysBuild = true

func testFirewallUnsigned() bool { return os.Getenv("DMG_TEST_FIREWALL_UNSIGNED") == "1" }
