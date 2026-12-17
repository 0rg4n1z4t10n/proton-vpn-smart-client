package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const testServers = `{"LogicalServers":[
 {"Name":"CH#1","ExitCountry":"CH","City":"Zurich","Status":1,"Tier":2,"Load":10,
  "Servers":[{"EntryIP":"127.0.0.1","Status":1,"X25519PublicKey":"not-a-key"}]},
 {"Name":"CH#2","ExitCountry":"CH","City":"Geneva","Status":1,"Tier":2,"Load":20,
  "Servers":[{"EntryIP":"127.0.0.1","Status":1,"X25519PublicKey":"not-a-key"}]},
 {"Name":"DE#1","ExitCountry":"DE","Status":1,"Tier":0,
  "Servers":[{"EntryIP":"127.0.0.1","Status":1,"X25519PublicKey":"not-a-key"}]}]}`

func decode(t *testing.T, a answer, v any) {
	t.Helper()
	var w struct {
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if err := json.Unmarshal(a.JSON(), &w); err != nil {
		t.Fatal(err)
	}
	if w.Error != "" {
		t.Fatalf("error answer: %s", w.Error)
	}
	if err := json.Unmarshal(w.Result, v); err != nil {
		t.Fatalf("%v in %s", err, w.Result)
	}
}

func TestMatch(t *testing.T) {
	var m struct {
		Servers []struct{ Name string }
		Sample  int
	}
	decode(t, match(`{"filter":{"countries":["ch"]},"request":{"url":"https://example.com"}}`, testServers), &m)
	if len(m.Servers) != 2 || m.Sample != 1 {
		t.Fatalf("got %d servers, sample %d", len(m.Servers), m.Sample)
	}
}

func TestRunReportsEachServer(t *testing.T) {
	k := base64.StdEncoding.EncodeToString(make([]byte, 32))
	var r struct {
		Sampled int
		Best    *struct{}
		Servers []struct {
			OK    bool
			Error string
		}
	}
	decode(t, run(context.Background(), `{"filter":{"countries":["CH"]},"request":{"url":"https://example.com"},"sample":{"percent":100}}`, testServers, k), &r)
	if r.Sampled != 2 || r.Best != nil {
		t.Fatalf("sampled %d best %v", r.Sampled, r.Best)
	}
	for _, s := range r.Servers {
		if s.OK || s.Error == "" {
			t.Fatalf("want a per-server error, got %+v", s)
		}
	}
}

func TestBadKey(t *testing.T) {
	a := run(context.Background(), `{"request":{"url":"https://example.com"}}`, testServers, "short")
	if !strings.Contains(a.Error, "private key") {
		t.Fatalf("got %s", a.JSON())
	}
}

func TestRoute(t *testing.T) {
	cfg := `{"sets":[
	 {"name":"swiss","domains":["example.ch"],"probe":{"filter":{"countries":["CH"]},"request":{"url":"https://example.ch"}}},
	 {"name":"rest","domains":["*"],"server":"DE#1","probe":{"request":{"url":"https://example.com"}}}]}`
	for host, want := range map[string]string{"www.example.ch": "swiss", "other.org": "rest"} {
		var got string
		decode(t, route(cfg, host), &got)
		if got != want {
			t.Errorf("%s: got %q want %q", host, got, want)
		}
	}
	var none string
	decode(t, route(`{"sets":[{"name":"a","domains":["a.com"],"probe":{"request":{"url":"https://a.com"}}}]}`, "b.com"), &none)
	if none != "" {
		t.Fatalf("got %q", none)
	}
}
