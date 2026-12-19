// Command smartvpn-mcp is a Model Context Protocol server (stdio) that lets
// an agent control and configure SmartVPN on this Mac. It talks to the
// SmartVPN helper over its control socket, which only admin users can open.
// Signing in stays in the app, so no password ever passes through an agent.
//
// Add it to an MCP client as a stdio server with the command
// /usr/local/bin/smartvpn-mcp.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/engine"
)

var (
	version    = "dev"
	socketPath = flag.String("socket", "/var/run/smartvpnd.sock", "the helper's control socket")
)

func main() {
	flag.Parse()
	s := &server{call: dialHelper(*socketPath)}
	if err := s.run(os.Stdin, os.Stdout); err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(os.Stderr, "smartvpn-mcp:", err)
		os.Exit(1)
	}
}

// reply is the helper's answer: the engine's response plus helper fields.
type reply struct {
	engine.Response
	Daemon json.RawMessage `json:"daemon,omitempty"`
}

type caller func(engine.Request) (reply, error)

// dialHelper sends one command per connection to the helper.
func dialHelper(path string) caller {
	return func(req engine.Request) (reply, error) {
		var out reply
		c, err := net.DialTimeout("unix", path, 5*time.Second)
		if err != nil {
			return out, fmt.Errorf("can't reach the SmartVPN helper at %s (is SmartVPN installed with the PKG, and is this user an admin?): %w", path, err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Minute))
		if err := json.NewEncoder(c).Encode(req); err != nil {
			return out, err
		}
		sc := bufio.NewScanner(c)
		sc.Buffer(make([]byte, 16<<20), 16<<20)
		if !sc.Scan() {
			if err := sc.Err(); err != nil {
				return out, err
			}
			return out, io.ErrUnexpectedEOF
		}
		if err := json.Unmarshal(sc.Bytes(), &out); err != nil {
			return out, err
		}
		return out, nil
	}
}

// JSON-RPC 2.0 messages.
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type server struct {
	call caller
	mu   sync.Mutex
}

const protocolVersion = "2025-06-18"

func (s *server) run(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 16<<20), 16<<20)
	enc := json.NewEncoder(out)
	var wmu sync.Mutex
	write := func(v any) {
		wmu.Lock()
		defer wmu.Unlock()
		enc.Encode(v)
	}
	var wg sync.WaitGroup
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			write(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue // a notification
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.handle(req)
			resp := rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res}
			if err != nil {
				resp.Result, resp.Error = nil, err
			}
			write(resp)
		}()
	}
	wg.Wait()
	if err := sc.Err(); err != nil {
		return err
	}
	return io.EOF
}

func (s *server) handle(req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(req.Params, &p)
		v := p.ProtocolVersion
		if v == "" {
			v = protocolVersion
		}
		return map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "smartvpn", "version": version},
			"instructions": "SmartVPN is a Proton VPN client. Read get_status first. The configuration (protocol, transport, " +
				"default route, domain sets with domain and address rules, probes, proxies, NetShield, VPN Accelerator, " +
				"port forwarding) is one JSON document: read it with get_config and replace it with set_config. " +
				"Sign-in happens in the SmartVPN app, never here.",
		}, nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return map[string]any{"tools": toolList()}, nil
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{-32602, "invalid params"}
		}
		text, err := s.callTool(p.Name, p.Arguments)
		if err != nil {
			var unknown errUnknownTool
			if errors.As(err, &unknown) {
				return nil, &rpcError{-32602, err.Error()}
			}
			return toolResult(err.Error(), true), nil
		}
		return toolResult(text, false), nil
	}
	return nil, &rpcError{-32601, "method not found: " + req.Method}
}

func toolResult(text string, isError bool) map[string]any {
	return map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}
}

type tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }

func readOnly() map[string]any { return map[string]any{"readOnlyHint": true} }

func toolList() []tool {
	return []tool{
		{"get_status", "Whether SmartVPN is connected, to which servers, traffic per route, the forwarded port and the local proxies.", obj(nil), readOnly()},
		{"connect", "Connect the VPN with the current configuration.", obj(nil), nil},
		{"disconnect", "Disconnect the VPN.", obj(nil), nil},
		{"list_servers", "Proton servers in the account's plan, optionally for one country (two-letter code). Lists name, city, load, score and features.", obj(map[string]any{
			"country":     str("Two-letter country code, for example CH."),
			"include_all": map[string]any{"type": "boolean", "description": "Also list servers outside the plan."},
		}), readOnly()},
		{"get_config", "The whole configuration as JSON text, the format set_config takes.", obj(nil), readOnly()},
		{"set_config", "Replace the whole configuration with JSON text in get_config's format. Unknown fields are refused. Reconnects if the change needs it.", obj(map[string]any{
			"config": str("The configuration JSON."),
		}, "config"), nil},
		{"set_location", "Point the default route at a country (fastest server there), at a server by name, or at the fastest server anywhere when both are empty, keeping the rest of the configuration.", obj(map[string]any{
			"country": str("Two-letter country code, or empty."),
			"server":  str("A server name such as CH#12, or empty."),
		}), nil},
		{"probe", "Probe servers with an HTTP request and rank them, without changing anything. Takes a selection: mode \"probe\", country and probe {url, method, expectStatus, rankBy, samplePercent, timeoutSeconds}.", obj(map[string]any{
			"selection": map[string]any{"type": "object", "description": "A selection as in the configuration's default or a domain set."},
		}, "selection"), readOnly()},
		{"get_logs", "The helper's recent log lines.", obj(map[string]any{
			"lines": map[string]any{"type": "integer", "description": "How many of the newest lines (default 200)."},
		}), readOnly()},
	}
}

type errUnknownTool string

func (e errUnknownTool) Error() string { return "unknown tool " + string(e) }

func (s *server) do(req engine.Request) (reply, error) {
	r, err := s.call(req)
	if err != nil {
		return r, err
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

func pretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func (s *server) callTool(name string, args json.RawMessage) (string, error) {
	var a map[string]any
	json.Unmarshal(args, &a)
	sarg := func(k string) string { v, _ := a[k].(string); return strings.TrimSpace(v) }
	if name == "set_location" || name == "set_config" {
		// Read-modify-write of the configuration, one at a time.
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	switch name {
	case "get_status":
		r, err := s.do(engine.Request{Cmd: "status"})
		if err != nil {
			return "", err
		}
		return pretty(map[string]any{"status": r.Status, "helper": r.Daemon}), nil
	case "connect", "disconnect":
		r, err := s.do(engine.Request{Cmd: name})
		if err != nil {
			return "", err
		}
		return pretty(r.Status), nil
	case "list_servers":
		r, err := s.do(engine.Request{Cmd: "servers"})
		if err != nil {
			return "", err
		}
		country := strings.ToUpper(sarg("country"))
		all, _ := a["include_all"].(bool)
		var out []engine.ServerInfo
		for _, sv := range r.Servers {
			if (country == "" || sv.Country == country) && (all || sv.InPlan) {
				out = append(out, sv)
			}
		}
		sort.SliceStable(out, func(i, j int) bool { return out[i].Score < out[j].Score })
		if len(out) == 0 {
			return "No servers match.", nil
		}
		return pretty(out), nil
	case "get_config":
		r, err := s.do(engine.Request{Cmd: "exportConfig"})
		if err != nil {
			return "", err
		}
		return r.Config, nil
	case "set_config":
		cfg := sarg("config")
		if cfg == "" {
			return "", errors.New("config is empty")
		}
		r, err := s.do(engine.Request{Cmd: "importConfig", Config: cfg})
		if err != nil {
			return "", err
		}
		return "Saved. The configuration is now:\n" + r.Config, nil
	case "set_location":
		r, err := s.do(engine.Request{Cmd: "getSettings"})
		if err != nil || r.Settings == nil {
			return "", fmt.Errorf("read settings: %v", err)
		}
		st := *r.Settings
		sel := engine.Selection{Mode: engine.ModeFastest, Country: strings.ToUpper(sarg("country")), SecureCore: st.Default.SecureCore}
		if srv := sarg("server"); srv != "" {
			sel = engine.Selection{Mode: engine.ModeManual, Server: srv}
		}
		st.Default = sel
		r, err = s.do(engine.Request{Cmd: "setSettings", Settings: &st})
		if err != nil {
			return "", err
		}
		return pretty(map[string]any{"default": r.Settings.Default, "reconnected": r.ReconnectNeeded}), nil
	case "probe":
		raw, ok := a["selection"]
		if !ok {
			return "", errors.New("selection is missing")
		}
		b, _ := json.Marshal(raw)
		var sel engine.Selection
		if err := json.Unmarshal(b, &sel); err != nil {
			return "", fmt.Errorf("selection: %w", err)
		}
		r, err := s.do(engine.Request{Cmd: "probe", Selection: &sel})
		if err != nil {
			return "", err
		}
		return pretty(r.Probe), nil
	case "get_logs":
		r, err := s.do(engine.Request{Cmd: "logs"})
		if err != nil {
			return "", err
		}
		n := 200
		if v, ok := a["lines"].(float64); ok && v > 0 {
			n = int(v)
		}
		lines := r.Logs
		if len(lines) > n {
			lines = lines[len(lines)-n:]
		}
		return strings.Join(lines, "\n"), nil
	}
	return "", errUnknownTool(name)
}
