package engine

import (
	"testing"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

func TestFastestWithoutCountryPicksBestAnywhere(t *testing.T) {
	ls := func(name, country string, tier int, score float64) proton.LogicalServer {
		return proton.LogicalServer{Name: name, ExitCountry: country, Tier: tier, Score: score, Status: 1,
			Servers: []proton.PhysicalServer{{ID: name, EntryIP: "192.0.2.1", Status: 1, X25519PublicKey: "k"}}}
	}
	logicals := []proton.LogicalServer{ls("CH#9", "CH", 0, 3), ls("NL-FREE#1", "NL", 0, 2), ls("US#1", "US", 2, 1)}
	sel := Selection{Mode: ModeFastest}
	if err := sel.Validate(); err != nil {
		t.Fatal(err)
	}
	got := candidates(logicals, sel, link{proto: ProtoWireGuard, tr: "udp"}, 0)
	if len(got) != 2 || got[0].Logical != "NL-FREE#1" {
		t.Fatalf("free plan, any country: got %+v, want NL-FREE#1 first and no paid server", got)
	}
}
