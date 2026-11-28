//go:build uftest

package checks

import "net/netip"

// TreatAsPublicForTest lets tests of other packages (built with -tags
// uftest) stand up a "public" server on loopback; see treatAsPublic. Release
// builds have no such function.
func TreatAsPublicForTest(ap netip.AddrPort) (undo func()) { return treatAsPublic(ap) }
