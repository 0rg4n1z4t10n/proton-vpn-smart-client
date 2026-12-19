package engine

import (
	"context"
	"net"
	"testing"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

func TestPingOnceOpenAndRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	d := &net.Dialer{Timeout: pingTimeout}
	ctx := context.Background()
	open := ln.Addr().(*net.TCPAddr)
	if ms, ok := pingAt(ctx, d, open.IP.String(), open.Port); !ok || ms < 0 {
		t.Fatalf("open port: %v %v", ms, ok)
	}
	// A closed port answers with a reset: one round trip, so it counts.
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	port := closed.Addr().(*net.TCPAddr).Port
	closed.Close()
	if _, ok := pingAt(ctx, d, "127.0.0.1", port); !ok {
		t.Fatal("refused connection should count as a reply")
	}
}

func TestPingAddressPrefersOnlineEndpoint(t *testing.T) {
	l := proton.LogicalServer{Servers: []proton.PhysicalServer{
		{EntryIP: "192.0.2.1", Status: 0},
		{EntryIP: "192.0.2.2", Status: 1},
	}}
	if got := pingAddress(l); got != "192.0.2.2" {
		t.Fatalf("got %q", got)
	}
}
