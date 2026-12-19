package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/probe"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// answer is what every call returns: {"result": ...} or {"error": "..."}.
type answer struct {
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

func fail(err error) answer { return answer{Error: err.Error()} }

// JSON encodes the answer, falling back to an error answer.
func (a answer) JSON() []byte {
	b, err := json.Marshal(a)
	if err != nil {
		b, _ = json.Marshal(answer{Error: err.Error()})
	}
	return b
}

func key(b64 string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(b) != 32 {
		return k, errors.New("private key: want 32 bytes in base64")
	}
	copy(k[:], b)
	return k, nil
}

func servers(js string) ([]proton.LogicalServer, error) {
	var list []proton.LogicalServer
	if err := json.Unmarshal([]byte(js), &list); err == nil {
		return list, nil
	}
	var wrapped struct{ LogicalServers []proton.LogicalServer }
	if err := json.Unmarshal([]byte(js), &wrapped); err != nil {
		return nil, errors.New("servers: want a JSON array of logical servers")
	}
	return wrapped.LogicalServers, nil
}

func run(ctx context.Context, specJSON, serversJSON, privateKey string) answer {
	var spec probe.Spec
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		return fail(errors.New("spec: " + err.Error()))
	}
	list, err := servers(serversJSON)
	if err != nil {
		return fail(err)
	}
	k, err := key(privateKey)
	if err != nil {
		return fail(err)
	}
	eng := &probe.Engine{Connector: &probe.WireGuardConnector{PrivateKey: k}}
	res, err := eng.Run(ctx, spec, list, nil, nil)
	if err != nil {
		return fail(err)
	}
	return answer{Result: res}
}

func match(specJSON, serversJSON string) answer {
	var spec probe.Spec
	if err := json.Unmarshal([]byte(specJSON), &spec); err != nil {
		return fail(errors.New("spec: " + err.Error()))
	}
	list, err := servers(serversJSON)
	if err != nil {
		return fail(err)
	}
	if spec.Request.URL == "" {
		spec.Request.URL = "https://example.invalid/"
	}
	if err := spec.Normalize(); err != nil {
		return fail(err)
	}
	m := probe.Match(list, spec.Filter)
	return answer{Result: map[string]any{"servers": m, "sample": probe.SampleSize(len(m), spec.Sample)}}
}

// route answers the domain set's name, or "" when no set takes the host.
// An empty string still goes out as a result, so the answer is never empty.
func route(configJSON, host string) answer {
	cfg, err := probe.ParseConfig([]byte(configJSON))
	if err != nil {
		return fail(err)
	}
	name := ""
	if set := cfg.Route(host); set != nil {
		name = set.Name
	}
	return answer{Result: &name}
}
