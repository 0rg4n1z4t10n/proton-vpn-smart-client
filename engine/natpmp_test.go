package engine

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/internal/fakeproton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

func TestPortForwardingOverNATPMP(t *testing.T) {
	api := proton.NewClient()
	e, err := New(Options{API: api, Logf: tunnel.TestLogf(t), ProbeWithMainKey: true})
	if err != nil {
		t.Fatal(err)
	}
	pub64, err := e.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	*api = *fakeAPI(t, []*fakeproton.Server{startFake(t, "CH#1", "CH", 200, mustB64(t, pub64))})
	e.api = api

	s := DefaultSettings()
	s.Transport = tunnel.TCP
	s.PortForwarding = true
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := e.SetSettings(ctx, s); err != nil {
		t.Fatal(err)
	}
	sys, _, err := netstack.CreateNetTUN([]netip.Addr{tunnel.ClientIPv4}, []netip.Addr{tunnel.DNSv4}, 1380)
	if err != nil {
		t.Fatal(err)
	}
	defer drainClose(sys)
	if err := e.Connect(ctx, sys, 0); err != nil {
		t.Fatal(err)
	}
	defer e.Disconnect()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		st := e.Status()
		if st.ForwardedPort == fakeproton.ForwardedPort {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no forwarded port: %+v", e.Status())
}

func TestCertificateFeatures(t *testing.T) {
	s := DefaultSettings()
	f := s.certFeatures()
	if !*f.SplitTCP || *f.PortForwarding || *f.NetShieldLevel != 0 {
		t.Fatalf("defaults: %+v", f)
	}
	off := false
	s.VPNAccelerator, s.PortForwarding = &off, true
	if f := s.certFeatures(); *f.SplitTCP || !*f.PortForwarding {
		t.Fatalf("toggled: %+v", f)
	}
	if s.featureKey() == DefaultSettings().featureKey() {
		t.Fatal("feature key should change")
	}
}
