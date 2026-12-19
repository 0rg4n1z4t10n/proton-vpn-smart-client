package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
)

// Request is a JSON command from the app. The same commands travel through
// a direct call (app process), a provider message (tunnel extension) or the
// helper daemon's socket.
type Request struct {
	Cmd string `json:"cmd"`
	// login
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	HVToken  string `json:"hvToken,omitempty"`
	HVType   string `json:"hvType,omitempty"`
	// AppVersion, when present, replaces the x-pm-appversion header from
	// now on; "" goes back to the default.
	AppVersion *string `json:"appVersion,omitempty"`
	// submit2fa
	Code string `json:"code,omitempty"`
	// servers
	Refresh bool `json:"refresh,omitempty"`
	// setSettings
	Settings *Settings `json:"settings,omitempty"`
	// probe
	Selection *Selection `json:"selection,omitempty"`
	// importConfig: the configuration as exportConfig writes it.
	Config string `json:"config,omitempty"`
	// ping: logical server names.
	Names []string `json:"names,omitempty"`
	// speedtest: one logical server name.
	Server string `json:"server,omitempty"`
	// logs: only lines numbered from this on (see LogRing.Since).
	Since *uint64 `json:"since,omitempty"`
}

// Response is the reply. Error is empty on success.
type Response struct {
	Error             string             `json:"error,omitempty"`
	ReconnectNeeded   bool               `json:"reconnectNeeded,omitempty"`
	Needs2FA          bool               `json:"needs2FA,omitempty"`
	HumanVerification *HumanVerification `json:"humanVerification,omitempty"`
	Status            *Status            `json:"status,omitempty"`
	Settings          *Settings          `json:"settings,omitempty"`
	Servers           []ServerInfo       `json:"servers,omitempty"`
	Probe             []ProbeLine        `json:"probe,omitempty"`
	// Pings maps server names to round-trip times in milliseconds (ping).
	Pings map[string]float64 `json:"pings,omitempty"`
	// Speed is a speed test's result (speedtest).
	Speed *SpeedResult `json:"speed,omitempty"`
	Logs  []string     `json:"logs,omitempty"`
	// LogNext is the number the next log line will get (logs).
	LogNext *uint64 `json:"logNext,omitempty"`
	// Config is the whole configuration as text (exportConfig, importConfig).
	Config string `json:"config,omitempty"`
}

// HumanVerification asks the app to show Proton's verification page and
// retry login with the token it returns.
type HumanVerification struct {
	URL     string   `json:"url"`
	Token   string   `json:"token"`
	Methods []string `json:"methods,omitempty"`
}

// ServerInfo is one logical server for the pickers.
type ServerInfo struct {
	Name       string   `json:"name"`
	Country    string   `json:"country"`
	City       string   `json:"city,omitempty"`
	Tier       int      `json:"tier"`
	Load       int      `json:"load"`
	Score      float64  `json:"score"`
	Online     bool     `json:"online"`
	SecureCore bool     `json:"secureCore,omitempty"`
	Features   int      `json:"features"`
	InPlan     bool     `json:"inPlan"`
	Transports []string `json:"transports"`
}

// HandleJSON runs one JSON command and returns the JSON reply.
func (e *Engine) HandleJSON(ctx context.Context, req []byte) []byte {
	var r Request
	var resp Response
	if err := json.Unmarshal(req, &r); err != nil {
		resp.Error = "bad request: " + err.Error()
	} else {
		resp = e.Handle(ctx, r)
	}
	out, _ := json.Marshal(resp)
	return out
}

// Handle runs one command. connect and disconnect belong to the host, which
// owns the system tunnel.
func (e *Engine) Handle(ctx context.Context, r Request) Response {
	var resp Response
	fail := func(err error) Response {
		resp.Error = err.Error()
		return resp
	}
	switch r.Cmd {
	case "status":
	case "logs":
		if e.opts.Logs != nil {
			var from uint64
			if r.Since != nil {
				from = *r.Since
			}
			lines, next := e.opts.Logs.Since(from)
			resp.Logs, resp.LogNext = lines, &next
		}
	case "reload":
		if err := e.Reload(); err != nil {
			return fail(err)
		}
	case "login":
		if r.AppVersion != nil {
			e.setAppVersion(*r.AppVersion)
		}
		pw := []byte(r.Password)
		_, err := e.api.Login(ctx, r.Username, pw, proton.LoginOptions{HumanVerificationToken: r.HVToken, HumanVerificationType: r.HVType})
		for i := range pw {
			pw[i] = 0
		}
		var hv *proton.HumanVerificationError
		switch {
		case errors.As(err, &hv):
			resp.HumanVerification = &HumanVerification{URL: hv.Challenge.VerificationPageURL(), Token: hv.Challenge.Token, Methods: hv.Challenge.Methods}
			resp.Error = "Proton asks you to confirm you're human"
			return resp
		case err != nil:
			return fail(explainLogin(err, e.api.CurrentAppVersion()))
		}
		e.forgetAccount()
		if s := e.api.Session(); s != nil && s.Needs2FA {
			resp.Needs2FA = true
			break
		}
		if err := e.refreshAccount(ctx); err != nil {
			return fail(err)
		}
	case "submit2fa":
		if err := e.api.Submit2FA(ctx, r.Code); err != nil {
			return fail(err)
		}
		if err := e.refreshAccount(ctx); err != nil {
			return fail(err)
		}
	case "logout":
		e.Disconnect()
		err := e.api.Logout(ctx)
		e.forgetAccount()
		if err != nil {
			e.logf("logout: %v", err)
		}
	case "getSettings":
		s := e.Settings()
		resp.Settings = &s
	case "exportConfig":
		resp.Config = ExportConfig(e.Settings())
	case "importConfig":
		s, err := ImportConfig(r.Config)
		if err != nil {
			return fail(err)
		}
		if err := e.SetSettings(ctx, s); err != nil {
			if errors.Is(err, ErrReconnectNeeded) {
				resp.ReconnectNeeded = true
			} else {
				return fail(err)
			}
		}
		cur := e.Settings()
		resp.Settings = &cur
		resp.Config = ExportConfig(cur)
	case "setSettings":
		if r.Settings == nil {
			return fail(errors.New("settings missing"))
		}
		if err := e.SetSettings(ctx, *r.Settings); err != nil {
			if errors.Is(err, ErrReconnectNeeded) {
				resp.ReconnectNeeded = true
			} else {
				resp.Error = err.Error()
			}
		}
		s := e.Settings()
		resp.Settings = &s
	case "servers":
		if s := e.api.Session(); s == nil || s.Anonymous || s.Needs2FA {
			return fail(ErrSignedOut)
		}
		logic, err := e.Logicals(ctx, r.Refresh)
		if err != nil {
			return fail(err)
		}
		e.mu.Lock()
		maxTier := e.st.MaxTier
		e.mu.Unlock()
		resp.Servers = serverInfos(logic, maxTier)
	case "probe":
		if r.Selection == nil {
			return fail(errors.New("selection missing"))
		}
		res, err := e.Probe(ctx, *r.Selection)
		if err != nil {
			return fail(err)
		}
		resp.Probe = probeLines(res)
	case "ping":
		if s := e.api.Session(); s == nil || s.Anonymous || s.Needs2FA {
			return fail(ErrSignedOut)
		}
		pings, err := e.Ping(ctx, r.Names)
		if err != nil {
			return fail(err)
		}
		resp.Pings = pings
	case "speedtest":
		if r.Server == "" {
			return fail(errors.New("server missing"))
		}
		res, err := e.SpeedTest(ctx, r.Server)
		if err != nil {
			return fail(err)
		}
		resp.Speed = &res
	case "speedtestCancel":
		e.CancelSpeedTest()
	default:
		return fail(errors.New("unknown command " + r.Cmd))
	}
	st := e.Status()
	resp.Status = &st
	return resp
}

// forgetAccount drops cached plan and server data after the account changed.
func (e *Engine) forgetAccount() {
	e.mu.Lock()
	e.st.Plan, e.st.MaxTier, e.st.Cert = "", 0, nil
	e.logic = nil
	e.mu.Unlock()
	e.save()
}

func serverInfos(logic []proton.LogicalServer, maxTier int) []ServerInfo {
	out := make([]ServerInfo, 0, len(logic))
	for _, l := range logic {
		si := ServerInfo{Name: l.Name, Country: l.ExitCountry, City: l.City, Tier: l.Tier, Load: l.Load, Score: l.Score,
			Online: l.Online(), SecureCore: l.SecureCore(), Features: l.Features, InPlan: l.Tier <= maxTier}
		seen := map[string]bool{}
		for _, s := range l.Servers {
			for _, tr := range []string{"udp", "tcp", "tls", "openvpn-udp", "openvpn-tcp"} {
				key := map[string]string{"udp": "WireGuardUDP", "tcp": "WireGuardTCP", "tls": "WireGuardTLS", "openvpn-udp": "OpenVPNUDP", "openvpn-tcp": "OpenVPNTCP"}[tr]
				if _, _, ok := s.EntryFor(key); ok && !seen[tr] {
					seen[tr] = true
				}
			}
		}
		for _, tr := range []string{"udp", "tcp", "tls", "openvpn-udp", "openvpn-tcp"} {
			if seen[tr] {
				si.Transports = append(si.Transports, tr)
			}
		}
		out = append(out, si)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Country < out[j].Country })
	return out
}

// setAppVersion changes the x-pm-appversion header and remembers it.
func (e *Engine) setAppVersion(v string) {
	v = strings.TrimSpace(v)
	if v == e.api.AppVersion {
		v = ""
	}
	e.mu.Lock()
	e.st.AppVersion = v
	e.mu.Unlock()
	e.api.SetAppVersion(v)
	e.save()
}

// explainLogin adds a plain hint to a sign-in error that may come from
// Proton refusing the app identity.
func explainLogin(err error, appVersion string) error {
	var api *proton.APIError
	if !errors.As(err, &api) || !api.AppRefused() {
		return err
	}
	return fmt.Errorf("%w. Proton may not accept the app identity this app sends (%q). You can change it under Advanced and sign in again", err, appVersion)
}
