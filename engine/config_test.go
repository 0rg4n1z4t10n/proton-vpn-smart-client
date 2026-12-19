package engine

import (
	"strings"
	"testing"
)

func TestConfigRoundTrip(t *testing.T) {
	s := DefaultSettings()
	s.PortForwarding = true
	s.DomainSets = []DomainSet{{ID: "v", Name: "Video", Domains: []string{"video.test"}, Enabled: true, Selection: Selection{Mode: ModeFastest, Country: "US"}}}
	text := ExportConfig(s)
	if !strings.Contains(text, `"smartvpn": 1`) {
		t.Fatalf("no version line:\n%s", text)
	}
	got, err := ImportConfig(text)
	if err != nil {
		t.Fatal(err)
	}
	if ExportConfig(got) != text {
		t.Fatalf("round trip changed the text:\n%s\n%s", text, ExportConfig(got))
	}
	if _, err := ImportConfig(`{"smartvpn":1,"protocl":"wireguard"}`); err == nil {
		t.Fatal("a misspelt field should be an error")
	}
	if _, err := ImportConfig(`{"smartvpn":1,"default":{"mode":"probe"}}`); err == nil {
		t.Fatal("an invalid selection should be an error")
	}
}
