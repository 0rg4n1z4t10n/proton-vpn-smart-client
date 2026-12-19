package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
)

func TestMCPSession(t *testing.T) {
	var mu sync.Mutex
	var got []engine.Request
	s := &server{call: func(req engine.Request) (reply, error) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, req)
		var r reply
		switch req.Cmd {
		case "exportConfig":
			r.Config = engine.ExportConfig(engine.DefaultSettings())
		case "getSettings":
			st := engine.DefaultSettings()
			r.Settings = &st
		case "setSettings":
			r.Settings = req.Settings
		case "status":
			r.Status = &engine.Status{SignedIn: true}
		}
		return r, nil
	}}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"set_location","arguments":{"country":"nl"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"bogus"}`,
	}, "\n")
	var out bytes.Buffer
	s.run(strings.NewReader(in), &out)
	resp := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		id, _ := json.Marshal(m["id"])
		resp[string(id)] = m
	}
	if len(resp) != 6 {
		t.Fatalf("want 6 answers (none for the notification), got %d:\n%s", len(resp), out.String())
	}
	init := resp["1"]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize: %v", init)
	}
	tools := resp["2"]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(toolList()) {
		t.Fatalf("tools/list: %d tools", len(tools))
	}
	text := resp["3"]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"smartvpn": 1`) {
		t.Fatalf("get_config: %s", text)
	}
	var last engine.Request
	for _, r := range got {
		if r.Cmd == "setSettings" {
			last = r
		}
	}
	if last.Cmd != "setSettings" || last.Settings.Default.Country != "NL" || last.Settings.Default.Mode != engine.ModeFastest {
		t.Fatalf("set_location sent %+v", last)
	}
	if resp["5"]["error"] == nil || resp["6"]["error"] == nil {
		t.Fatalf("unknown tool and method should be errors: %v %v", resp["5"], resp["6"])
	}
}
