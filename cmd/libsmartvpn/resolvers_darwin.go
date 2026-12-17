//go:build darwin || ios

package main

/*
#cgo LDFLAGS: -lresolv
#include <resolv.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>

// smartvpn_resolvers writes the system's DNS servers, comma-separated,
// into out. It works inside a tunnel extension, where /etc/resolv.conf
// can't be read.
static int smartvpn_resolvers(char *out, int outlen) {
	struct __res_state st;
	memset(&st, 0, sizeof st);
	if (res_ninit(&st) != 0) {
		return -1;
	}
	union res_sockaddr_union addrs[MAXNS];
	int n = res_getservers(&st, addrs, MAXNS);
	int used = 0;
	out[0] = 0;
	for (int i = 0; i < n; i++) {
		char buf[INET6_ADDRSTRLEN];
		const char *s = NULL;
		if (addrs[i].sin.sin_family == AF_INET) {
			s = inet_ntop(AF_INET, &addrs[i].sin.sin_addr, buf, sizeof buf);
		} else if (addrs[i].sin6.sin6_family == AF_INET6) {
			s = inet_ntop(AF_INET6, &addrs[i].sin6.sin6_addr, buf, sizeof buf);
		}
		if (s == NULL) {
			continue;
		}
		int l = (int)strlen(s);
		if (used + l + 2 > outlen) {
			break;
		}
		if (used > 0) {
			out[used++] = ',';
		}
		memcpy(out + used, s, l);
		used += l;
		out[used] = 0;
	}
	res_ndestroy(&st);
	return n;
}
*/
import "C"

import (
	"net/netip"
	"strings"
	"unsafe"
)

func systemResolvers() []netip.AddrPort {
	buf := make([]byte, 512)
	if C.smartvpn_resolvers((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf))) < 0 {
		return nil
	}
	s := string(buf[:strings.IndexByte(string(buf), 0)])
	var out []netip.AddrPort
	for _, f := range strings.Split(s, ",") {
		if a, err := netip.ParseAddr(f); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}
