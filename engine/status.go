package engine

import "time"

// Status is a snapshot for the app's UI.
type Status struct {
	SignedIn  bool         `json:"signedIn"`
	Username  string       `json:"username,omitempty"`
	Plan      string       `json:"plan,omitempty"`
	Connected bool         `json:"connected"`
	Since     time.Time    `json:"since,omitempty"`
	Transport string       `json:"transport"`
	Protocol  string       `json:"protocol"`
	Paths     []PathStatus `json:"paths,omitempty"`
	// AppVersion is the x-pm-appversion header Proton gets.
	AppVersion string `json:"appVersion"`
	// ForwardedPort is the public port Proton forwards to this device
	// (port forwarding on), and PortForwardError why there is none.
	ForwardedPort int `json:"forwardedPort,omitempty"`
	// Proxies are the local proxies running.
	Proxies          []ProxyStatus `json:"proxies,omitempty"`
	PortForwardError string        `json:"portForwardError,omitempty"`
	// DefaultAppVersion is what AppVersion is when no override is saved.
	DefaultAppVersion string `json:"defaultAppVersion"`
}

// PathStatus is where the default route or one domain set goes.
type PathStatus struct {
	ID        string        `json:"id"` // "" is the default route
	Name      string        `json:"name"`
	Mode      SelectionMode `json:"mode"`
	Server    string        `json:"server,omitempty"`
	Country   string        `json:"country,omitempty"`
	Endpoint  string        `json:"endpoint,omitempty"`
	RxBytes   uint64        `json:"rxBytes"`
	TxBytes   uint64        `json:"txBytes"`
	Handshake time.Time     `json:"handshake,omitempty"`
	Pinned    int           `json:"pinnedAddresses"`
	LastProbe time.Time     `json:"lastProbe,omitempty"`
	NextProbe time.Time     `json:"nextProbe,omitempty"`
	Probe     []ProbeLine   `json:"probe,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// ProbeLine is one server's last probe, best first.
type ProbeLine struct {
	Server    string  `json:"server"`
	OK        bool    `json:"ok"`
	Status    int     `json:"status,omitempty"`
	LatencyMs float64 `json:"latencyMs,omitempty"`
	Error     string  `json:"error,omitempty"`
}

func probeLines(rs []ProbeResult) []ProbeLine {
	ordered := bestOf(rs)
	for _, r := range rs {
		if !r.OK {
			ordered = append(ordered, r)
		}
	}
	out := make([]ProbeLine, 0, len(ordered))
	for _, r := range ordered {
		out = append(out, ProbeLine{Server: r.Endpoint.Logical, OK: r.OK, Status: r.Status, LatencyMs: float64(r.Latency.Microseconds()) / 1000, Error: r.Error})
	}
	return out
}

// Status reports the engine's state.
func (e *Engine) Status() Status {
	sess := e.api.Session()
	appVersion := e.api.CurrentAppVersion()
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{
		SignedIn:          sess != nil && !sess.Anonymous && !sess.Needs2FA,
		Plan:              e.st.Plan,
		Transport:         string(e.st.Settings.transport()),
		Protocol:          e.st.Settings.protocol(),
		AppVersion:        appVersion,
		DefaultAppVersion: e.api.AppVersion,
	}
	if sess != nil {
		st.Username = sess.Username
	}
	r := e.run
	if r == nil {
		return st
	}
	st.Connected, st.Since = true, r.since
	st.ForwardedPort, st.PortForwardError = int(r.fwdPort), r.fwdErr
	if r.proxies != nil {
		st.Proxies = r.proxies.status()
	}
	pinned := r.router.pinnedCount()
	order := []struct{ id, name string }{{"", "Everything else"}}
	for _, d := range e.st.Settings.DomainSets {
		if d.Enabled {
			order = append(order, struct{ id, name string }{d.ID, d.Name})
		}
	}
	for _, o := range order {
		p := r.paths[o.id]
		if p == nil {
			continue
		}
		ps := PathStatus{ID: o.id, Name: o.name, Mode: p.sel.Mode, Pinned: pinned[o.id], LastProbe: p.lastProbe, Probe: probeLines(p.results), Error: p.err}
		if p.sel.Mode == ModeProbe && p.sel.Probe != nil && p.sel.Probe.IntervalMinutes > 0 && !p.lastProbe.IsZero() {
			ps.NextProbe = p.lastProbe.Add(time.Duration(p.sel.Probe.IntervalMinutes) * time.Minute)
		}
		if s := p.sess; s != nil {
			ps.Server, ps.Country, ps.Endpoint = s.ep.Logical, s.ep.Country, s.addr.String()
			ps.RxBytes, ps.TxBytes, ps.Handshake = s.stats()
		}
		st.Paths = append(st.Paths, ps)
	}
	return st
}
