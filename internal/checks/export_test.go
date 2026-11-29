//go:build !uftest

package checks

import "net/netip"

// TreatAsPublicForTest: see treatAsPublic.
func TreatAsPublicForTest(ap netip.AddrPort) (undo func()) { return treatAsPublic(ap) }
