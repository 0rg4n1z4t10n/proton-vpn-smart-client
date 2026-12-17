//go:build !darwin && !ios

package main

import "net/netip"

// systemResolvers leaves the engine's default (/etc/resolv.conf).
func systemResolvers() []netip.AddrPort { return nil }
