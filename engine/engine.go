package engine

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/openvpn"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/proton"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// Options configure an engine.
type Options struct {
	// StateDir keeps the session, key, certificate and settings. Empty keeps
	// everything in memory.
	StateDir string
	// DeviceName labels the certificate in the Proton account.
	DeviceName string
	// Protect is called on every socket a tunnel opens (macOS uses it to
	// keep tunnel traffic off the tunnel itself).
	Protect tunnel.ProtectSocket
	Logf    tunnel.Logf
	// Logs, if set, backs the "logs" command.
	Logs *LogRing
	// API overrides the Proton client (tests).
	API *proton.Client
	// Prober overrides the default probe runner (tests).
	Prober Prober
	// ProbeWithMainKey probes with the connection's key instead of a
	// separate one. Only for tests against servers that know one key.
	ProbeWithMainKey bool
	// Routes adds and removes host routes for single addresses, so direct
	// domain sets skip the tunnel (or, when only domain sets use the VPN,
	// so their addresses enter it). See Plan. Without it, direct sets'
	// traffic is dropped when it reaches the tunnel.
	Routes RouteHook
	// SystemResolvers returns the network's own DNS servers. Prepare calls
	// it before the host takes over DNS; direct names are resolved with
	// them. The default reads /etc/resolv.conf.
	SystemResolvers func() []netip.AddrPort
	// OpenVPNCA and OpenVPNTLSCrypt replace Proton's OpenVPN CA and
	// tls-crypt key (tests).
	OpenVPNCA       *x509.CertPool
	OpenVPNTLSCrypt *openvpn.StaticKey
	// ProxyDial opens the local proxies' connections; the default dials
	// through the system, whose routes lead into the tunnel (tests pass a
	// user-space stack).
	ProxyDial func(ctx context.Context, network, addr string) (net.Conn, error)
	// AppVersion is the default x-pm-appversion; "" means the platform's
	// (PlatformAppVersion). A value saved at sign-in overrides it.
	AppVersion string
}

// Engine is the VPN core. One engine runs inside each host: the packet
// tunnel extension, the macOS helper daemon, or the app (sign-in and
// server list only).
type Engine struct {
	opts Options
	api  *proton.Client
	// defaultAppVersion is the identity sent when none is saved.
	defaultAppVersion string
	prober            Prober
	// speedCancel stops the running speed test (nil when none runs).
	speedMu     sync.Mutex
	speedCancel context.CancelFunc

	mu    sync.Mutex
	st    state
	key   *proton.KeyPair
	pkey  *proton.KeyPair
	logic []proton.LogicalServer
	logAt time.Time
	// resolvers are the network's DNS servers, read by Prepare.
	resolvers []netip.AddrPort

	run *running
}

// Plan says how the host should set up routes and DNS for the current
// settings. Hosts read it before they connect.
func (e *Engine) Plan() NetworkPlan { return e.Settings().Plan() }

// running is the state of a connected engine.
type running struct {
	ctx      context.Context
	cancel   context.CancelFunc
	dev      tun.Device
	offset   int
	router   *Router
	direct   *directSink
	sessions map[string]*session
	paths    map[string]*path
	since    time.Time
	wg       sync.WaitGroup
	wmu      sync.Mutex
	// natpmp carries NAT-PMP answers; fwdPort and fwdErr (under e.mu) are
	// the forwarded port and why there is none.
	natpmp  chan []byte
	fwdPort uint16
	fwdErr  string
	proxies *proxies
}

// path is the server a domain set (or the default route, ID "") uses.
type path struct {
	set       string
	sel       Selection
	sess      *session
	lastProbe time.Time
	results   []ProbeResult
	err       string
	busy      bool
}

// New creates an engine and loads its saved state.
func New(opts Options) (*Engine, error) {
	if opts.DeviceName == "" {
		opts.DeviceName = "SmartVPN"
		if h, err := os.Hostname(); err == nil {
			opts.DeviceName = "SmartVPN " + h
		}
	}
	e := &Engine{opts: opts, api: opts.API}
	if e.api == nil {
		e.api = proton.NewClient()
	}
	st, err := loadState(opts.StateDir)
	if err != nil {
		e.logf("saved state unreadable, starting fresh: %v", err)
	}
	e.st = st
	if st.Session != nil {
		e.api.SetSession(st.Session)
	}
	e.defaultAppVersion = opts.AppVersion
	if e.defaultAppVersion == "" {
		e.defaultAppVersion = PlatformAppVersion()
	}
	if e.api.AppVersion == proton.DefaultAppVersion {
		e.api.AppVersion = e.defaultAppVersion
	}
	if staleOverride(st.AppVersion) {
		e.logf("app identity %q replaced by %q", st.AppVersion, e.api.AppVersion)
		e.st.AppVersion = ""
	}
	if e.st.AppVersion != "" {
		e.api.SetAppVersion(e.st.AppVersion)
	}
	e.api.OnSessionChange = func(s *proton.Session) {
		e.mu.Lock()
		e.st.Session = s
		st := e.st
		e.mu.Unlock()
		if err := saveState(opts.StateDir, st); err != nil {
			e.logf("save state: %v", err)
		}
	}
	e.prober = opts.Prober
	if e.prober == nil {
		e.prober = &netProber{cfg: e.probeConfig, logf: opts.Logf, ovpn: func(ep Endpoint) (openvpn.Config, bool, error) {
			if e.Settings().protocol() != ProtoOpenVPN {
				return openvpn.Config{}, false, nil
			}
			c, err := e.probeOVPNConfig(ep)
			return c, true, err
		}}
	}
	return e, nil
}

func (e *Engine) logf(f string, a ...any) {
	if e.opts.Logf != nil {
		e.opts.Logf(f, a...)
	}
}

func (e *Engine) save() {
	e.mu.Lock()
	st := e.st
	e.mu.Unlock()
	if err := saveState(e.opts.StateDir, st); err != nil {
		e.logf("save state: %v", err)
	}
}

// Reload re-reads saved state, e.g. after the app signed in on its side.
func (e *Engine) Reload() error {
	st, err := loadState(e.opts.StateDir)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.st = st
	e.key, e.pkey = nil, nil
	e.mu.Unlock()
	if st.Session != nil {
		e.api.SetSession(st.Session)
	}
	return nil
}

// Settings returns the current settings.
func (e *Engine) Settings() Settings {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st.Settings
}

// SetSettings validates, saves and, when connected, applies new settings.
// Paths whose selection did not change keep their server.
func (e *Engine) SetSettings(ctx context.Context, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	e.mu.Lock()
	old := e.st.Settings
	e.st.Settings = s
	r := e.run
	e.mu.Unlock()
	e.save()
	if r == nil {
		return nil
	}
	if old.Transport != s.Transport || old.Port != s.Port || old.AllowIPv6 != s.AllowIPv6 || old.featureKey() != s.featureKey() || old.Protocol != s.Protocol || !samePlan(old.Plan(), s.Plan()) || !reflect.DeepEqual(old.Proxies, s.Proxies) {
		// Every session changes; the host reconnects.
		return ErrReconnectNeeded
	}
	r.router.setDomainSets(s.DomainSets)
	return e.syncPaths(ctx, r, s)
}

// ErrReconnectNeeded means a setting changed that needs a fresh connection.
var ErrReconnectNeeded = errors.New("reconnect to apply these settings")

// keyPair loads or creates the WireGuard/Ed25519 key.
func (e *Engine) keyPair() (*proton.KeyPair, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.key != nil {
		return e.key, nil
	}
	if e.st.KeySeed != "" {
		k, err := proton.KeyPairFromSeed(e.st.KeySeed)
		if err == nil {
			e.key = k
			return k, nil
		}
	}
	k, err := proton.NewKeyPair()
	if err != nil {
		return nil, err
	}
	e.key = k
	e.st.KeySeed = k.SeedBase64()
	e.st.Cert = nil
	return k, nil
}

// probeKeyPair returns the key used for probes, making one if needed.
func (e *Engine) probeKeyPair() (*proton.KeyPair, error) {
	if e.opts.ProbeWithMainKey {
		return e.keyPair()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pkey != nil {
		return e.pkey, nil
	}
	if e.st.ProbeKeySeed != "" {
		if k, err := proton.KeyPairFromSeed(e.st.ProbeKeySeed); err == nil {
			e.pkey = k
			return k, nil
		}
	}
	k, err := proton.NewKeyPair()
	if err != nil {
		return nil, err
	}
	e.pkey = k
	e.st.ProbeKeySeed = k.SeedBase64()
	e.st.ProbeCert = nil
	return k, nil
}

// ensureProbeCert registers the probe key with Proton when it has no
// valid certificate. Probes use no NetShield filtering.
func (e *Engine) ensureProbeCert(ctx context.Context) error {
	if e.opts.ProbeWithMainKey {
		return nil
	}
	k, err := e.probeKeyPair()
	if err != nil {
		return err
	}
	e.mu.Lock()
	cert := e.st.ProbeCert
	e.mu.Unlock()
	if cert != nil && time.Now().Unix() < cert.RefreshTime {
		return nil
	}
	off := 0
	c, err := e.requestCert(ctx, k, e.opts.DeviceName+" (probe)", proton.CertificateFeatures{NetShieldLevel: &off})
	if err != nil {
		if usable(cert) {
			e.logf("renew probe certificate later: %v", err)
			return nil
		}
		return fmt.Errorf("register probe key with Proton: %w", err)
	}
	e.mu.Lock()
	e.st.ProbeCert = c
	e.mu.Unlock()
	e.save()
	return nil
}

// PublicKey returns the client's WireGuard public key (base64).
func (e *Engine) PublicKey() (string, error) {
	k, err := e.keyPair()
	if err != nil {
		return "", err
	}
	p, err := k.X25519PublicKey()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(p[:]), nil
}

// ensureAccount makes sure the key has a valid certificate and the plan,
// ports and server list are known.
func (e *Engine) ensureAccount(ctx context.Context) error {
	if s := e.api.Session(); s == nil || s.Anonymous || s.Needs2FA {
		return ErrSignedOut
	}
	k, err := e.keyPair()
	if err != nil {
		return err
	}
	e.mu.Lock()
	cert, set, have, needPlan := e.st.Cert, e.st.Settings, e.st.CertFeatures, e.st.Plan == ""
	e.mu.Unlock()
	if have == "" && cert != nil && set.featureKey() == (Settings{NetShieldLevel: e.st.CertNS}).featureKey() {
		// Certificates before 0.0.6 recorded only NetShield; Proton's
		// defaults (Accelerator on, no port forwarding) match the rest.
		have = set.featureKey()
	}
	if cert == nil || time.Now().Unix() >= cert.RefreshTime || have != set.featureKey() {
		c, err := e.requestCert(ctx, k, e.opts.DeviceName, set.certFeatures())
		switch {
		case err == nil:
			e.mu.Lock()
			e.st.Cert, e.st.CertNS, e.st.CertFeatures = c, set.NetShieldLevel, set.featureKey()
			e.mu.Unlock()
			e.save()
		case usable(cert):
			// Keep the current certificate and try again later.
			e.logf("renew certificate later: %v", err)
		default:
			return fmt.Errorf("register key with Proton: %w", err)
		}
	}
	if needPlan {
		if err := e.refreshAccount(ctx); err != nil {
			return err
		}
	}
	if e.Settings().usesProbe() {
		if err := e.ensureProbeCert(ctx); err != nil {
			return err
		}
	}
	_, err = e.Logicals(ctx, false)
	return err
}

// Prepare checks the account, renews the certificate and loads the server
// list. Hosts call it before they take over the system's routes and DNS, so
// these API calls still use the normal network.
func (e *Engine) Prepare(ctx context.Context) error {
	e.readResolvers()
	return e.ensureAccount(ctx)
}

func (e *Engine) readResolvers() {
	get := e.opts.SystemResolvers
	if get == nil {
		get = systemResolvers
	}
	var rs []netip.AddrPort
	for _, a := range get() {
		if !isTunnelDNS(a.Addr()) {
			rs = append(rs, a)
		}
	}
	if len(rs) == 0 {
		return
	}
	e.mu.Lock()
	e.resolvers = rs
	e.mu.Unlock()
}

// ErrSignedOut means no usable Proton session.
var ErrSignedOut = errors.New("not signed in")

func (e *Engine) refreshAccount(ctx context.Context) error {
	info, err := e.api.VPNInfo(ctx)
	if err != nil {
		return fmt.Errorf("read plan: %w", err)
	}
	ports, oports := proton.DefaultWireGuardPorts, proton.DefaultOpenVPNPorts
	if cc, err := e.api.ClientConfig(ctx); err == nil {
		if len(cc.DefaultPorts.WireGuard.UDP) > 0 {
			ports = cc.DefaultPorts.WireGuard
		}
		if len(cc.DefaultPorts.OpenVPN.UDP) > 0 || len(cc.DefaultPorts.OpenVPN.TCP) > 0 {
			oports = cc.DefaultPorts.OpenVPN
		}
	}
	e.mu.Lock()
	e.st.Plan = info.VPN.PlanTitle
	if e.st.Plan == "" {
		e.st.Plan = info.VPN.PlanName
	}
	if e.st.Plan == "" {
		e.st.Plan = "free"
	}
	e.st.MaxTier = info.VPN.MaxTier
	e.st.Ports, e.st.OpenVPNPorts = ports, oports
	e.mu.Unlock()
	e.save()
	return nil
}

// Logicals returns the server list, refreshed when older than 15 minutes
// or when force is set.
func (e *Engine) Logicals(ctx context.Context, force bool) ([]proton.LogicalServer, error) {
	e.mu.Lock()
	if !force && e.logic != nil && time.Since(e.logAt) < 15*time.Minute {
		l := e.logic
		e.mu.Unlock()
		return l, nil
	}
	e.mu.Unlock()
	l, err := e.api.Logicals(ctx)
	if err != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.logic != nil {
			return e.logic, nil
		}
		return nil, fmt.Errorf("server list: %w", err)
	}
	e.mu.Lock()
	e.logic, e.logAt = l, time.Now()
	e.mu.Unlock()
	return l, nil
}

// tunnelConfig builds the WireGuard config for an endpoint.
func (e *Engine) tunnelConfig(ep Endpoint) tunnel.Config {
	k, _ := e.keyPair()
	return e.configWith(k, ep)
}

// probeConfig is tunnelConfig with the probe key.
func (e *Engine) probeConfig(ep Endpoint) tunnel.Config {
	k, _ := e.probeKeyPair()
	return e.configWith(k, ep)
}

func (e *Engine) configWith(k *proton.KeyPair, ep Endpoint) tunnel.Config {
	e.mu.Lock()
	s, ports := e.st.Settings, e.st.Ports
	e.mu.Unlock()
	tr := s.transport()
	var priv [32]byte
	if k != nil {
		priv = k.X25519PrivateKey()
	}
	if len(ports.UDP) == 0 {
		ports = proton.DefaultWireGuardPorts
	}
	return tunnel.Config{
		PrivateKey:      priv,
		ServerPublicKey: ep.PublicKey,
		Endpoint:        netip.AddrPortFrom(ep.Entry, uint16(portFor(ep, tr, s.Port, ports))),
		Transport:       tr,
		IPv6:            s.AllowIPv6,
		ServerName:      ep.Logical,
	}
}

// Connect starts routing packets between dev, the system tunnel, and
// WireGuard sessions. It returns once the default path is up; domain sets
// connect in the background and use the default path until theirs is up.
// offset is the headroom dev needs in front of each packet (4 for utun).
func (e *Engine) Connect(ctx context.Context, dev tun.Device, offset int) error {
	e.mu.Lock()
	if e.run != nil {
		e.mu.Unlock()
		return errors.New("already connected")
	}
	e.mu.Unlock()
	if err := e.ensureAccount(ctx); err != nil {
		return err
	}
	s := e.Settings()
	rctx, cancel := context.WithCancel(context.Background())
	r := &running{ctx: rctx, cancel: cancel, dev: dev, offset: offset, sessions: map[string]*session{}, paths: map[string]*path{}, since: time.Now()}
	r.router = newRouter(func(p []byte) { e.writeTun(r, p) }, s.AllowIPv6)
	r.router.routeHook = e.routeHook()
	r.router.setDomainSets(s.DomainSets)
	if s.PortForwarding {
		r.natpmp = make(chan []byte, 4)
		r.router.natpmp = r.natpmp
	}
	e.mu.Lock()
	resolvers := e.resolvers
	e.mu.Unlock()
	if len(resolvers) == 0 {
		e.readResolvers()
		e.mu.Lock()
		resolvers = e.resolvers
		e.mu.Unlock()
	}
	if len(resolvers) == 0 {
		resolvers = fallbackResolvers
		if s.Default.Mode == ModeDirect || anyDirect(s) {
			e.logf("no network DNS servers found; direct names use %v", resolvers)
		}
	}
	r.direct = newDirectSink(rctx, resolvers, e.opts.Protect, r.router.Inbound, e.logf)

	if err := e.setPath(ctx, r, "", s.Default, false); err != nil {
		cancel()
		e.closeSessions(r)
		return err
	}
	e.mu.Lock()
	e.run = r
	e.mu.Unlock()
	r.wg.Add(2)
	go e.readLoop(r)
	go e.maintain(r)
	if r.natpmp != nil {
		r.wg.Add(1)
		go e.portForwarder(r)
	}
	if len(s.Proxies) > 0 {
		ps := e.startProxies(r, s.Proxies)
		e.mu.Lock()
		r.proxies = ps
		e.mu.Unlock()
	}
	if err := e.syncPaths(rctx, r, s); err != nil {
		e.logf("domain sets: %v", err)
	}
	return nil
}

// Disconnect closes every session. The host closes its tunnel device.
func (e *Engine) Disconnect() {
	e.mu.Lock()
	r := e.run
	e.run = nil
	e.mu.Unlock()
	if r == nil {
		return
	}
	r.cancel()
	e.closeSessions(r)
	if rs := r.router.routedAddrs(); len(rs) > 0 {
		r.router.applyRoutes(nil, rs)
	}
}

func anyDirect(s Settings) bool {
	for _, d := range s.DomainSets {
		if d.Enabled && d.Selection.Mode == ModeDirect {
			return true
		}
	}
	return false
}

func (e *Engine) routeHook() RouteHook {
	h := e.opts.Routes
	if h == nil {
		return nil
	}
	return func(add, remove []netip.Addr) error {
		err := h(add, remove)
		if err != nil {
			e.logf("host routes (+%d -%d): %v", len(add), len(remove), err)
		}
		return err
	}
}

// Wait blocks until the engine's goroutines end after Disconnect or a
// tunnel error.
func (e *Engine) waitStopped(r *running) { r.wg.Wait() }

func (e *Engine) closeSessions(r *running) {
	e.mu.Lock()
	ss := r.sessions
	r.sessions = map[string]*session{}
	e.mu.Unlock()
	for _, s := range ss {
		s.close()
	}
}

func (e *Engine) writeTun(r *running, p []byte) {
	buf := make([]byte, r.offset+len(p))
	copy(buf[r.offset:], p)
	r.wmu.Lock()
	_, err := r.dev.Write([][]byte{buf}, r.offset)
	r.wmu.Unlock()
	if err != nil && r.ctx.Err() == nil {
		e.logf("write to system tunnel: %v", err)
	}
}

func (e *Engine) readLoop(r *running) {
	defer r.wg.Done()
	n := r.dev.BatchSize()
	if n < 1 {
		n = 1
	}
	bufs := make([][]byte, n)
	for i := range bufs {
		bufs[i] = make([]byte, r.offset+65535)
	}
	sizes := make([]int, n)
	for r.ctx.Err() == nil {
		c, err := r.dev.Read(bufs, sizes, r.offset)
		if err != nil {
			if r.ctx.Err() == nil {
				e.logf("read from system tunnel: %v", err)
				if errors.Is(err, os.ErrClosed) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			continue
		}
		for i := 0; i < c; i++ {
			r.router.Outbound(bufs[i][r.offset : r.offset+sizes[i]])
		}
	}
}

// maintain expires routes, renews the certificate and re-probes.
func (e *Engine) maintain(r *running) {
	defer r.wg.Done()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-t.C:
		}
		r.router.expire()
		e.mu.Lock()
		cert := e.st.Cert
		gateOpen := e.st.CertGate.wait(time.Now()) == 0
		e.mu.Unlock()
		if cert != nil && time.Now().Unix() >= cert.RefreshTime && gateOpen {
			if err := e.ensureAccount(r.ctx); err != nil {
				e.logf("renew certificate: %v", err)
			}
		}
		e.mu.Lock()
		var due []*path
		for _, p := range r.paths {
			if p.sel.Mode != ModeProbe || p.sel.Probe == nil || p.sel.Probe.IntervalMinutes <= 0 || p.busy {
				continue
			}
			if time.Since(p.lastProbe) >= time.Duration(p.sel.Probe.IntervalMinutes)*time.Minute {
				due = append(due, p)
			}
		}
		e.mu.Unlock()
		for _, p := range due {
			go func(set string, sel Selection) {
				if err := e.setPath(r.ctx, r, set, sel, true); err != nil {
					e.logf("re-probe %q: %v", set, err)
				}
			}(p.set, p.sel)
		}
	}
}

// syncPaths brings domain-set paths in line with settings.
func (e *Engine) syncPaths(ctx context.Context, r *running, s Settings) error {
	want := map[string]Selection{"": s.Default}
	for _, d := range s.DomainSets {
		if d.Enabled {
			want[d.ID] = d.Selection
		}
	}
	e.mu.Lock()
	var drop []string
	for id := range r.paths {
		if _, ok := want[id]; !ok {
			drop = append(drop, id)
		}
	}
	type job struct {
		id  string
		sel Selection
	}
	var jobs []job
	for id, sel := range want {
		p := r.paths[id]
		if p == nil || !sameSelection(p.sel, sel) {
			jobs = append(jobs, job{id, sel})
		}
	}
	e.mu.Unlock()
	for _, id := range drop {
		e.dropPath(r, id)
	}
	var errs []error
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, j := range jobs {
		if j.id == "" {
			if err := e.setPath(ctx, r, "", j.sel, false); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.setPath(r.ctx, r, j.id, j.sel, false); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s: %w", j.id, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func sameSelection(a, b Selection) bool {
	if a.Mode != b.Mode || a.Country != b.Country || a.City != b.City || a.Server != b.Server || a.SecureCore != b.SecureCore {
		return false
	}
	if (a.Probe == nil) != (b.Probe == nil) {
		return false
	}
	if a.Probe == nil {
		return true
	}
	pa, pb := *a.Probe, *b.Probe
	return fmt.Sprint(pa) == fmt.Sprint(pb)
}

func (e *Engine) dropPath(r *running, id string) {
	r.router.setPath(id, nil)
	e.mu.Lock()
	p := r.paths[id]
	delete(r.paths, id)
	e.mu.Unlock()
	if p != nil && p.sess != nil {
		e.release(r, p.sess, 0)
	}
}

// setPath chooses a server for a path and moves the path to it. With
// reprobe set, a probe path switches only if the new best wins by the
// switch margin.
func (e *Engine) setPath(ctx context.Context, r *running, set string, sel Selection, reprobe bool) error {
	e.mu.Lock()
	p := r.paths[set]
	if p == nil {
		p = &path{set: set}
		r.paths[set] = p
	}
	if p.busy {
		e.mu.Unlock()
		return nil
	}
	p.busy = true
	p.sel = sel
	current := ""
	if p.sess != nil {
		current = p.sess.ep.ServerID
	}
	maxTier := e.st.MaxTier
	lk := e.st.Settings.link()
	p2p := set == "" && e.st.Settings.PortForwarding
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		p.busy = false
		e.mu.Unlock()
	}()

	if sel.Mode == ModeDirect {
		r.router.setPath(set, r.direct)
		r.router.setDirect(set, true)
		e.mu.Lock()
		old := p.sess
		p.sess, p.err, p.results = nil, "", nil
		e.mu.Unlock()
		if old != nil {
			e.release(r, old, 30*time.Second)
		}
		e.logf("%q now skips the VPN", set)
		return nil
	}
	defer r.router.setDirect(set, false)

	fail := func(err error) error {
		e.mu.Lock()
		p.err = err.Error()
		e.mu.Unlock()
		return err
	}
	logic, err := e.Logicals(ctx, false)
	if err != nil {
		return fail(err)
	}
	cands := candidates(logic, sel, lk, maxTier)
	if p2p && sel.Mode != ModeManual {
		if cands = onlyP2P(cands); len(cands) == 0 {
			return fail(fmt.Errorf("port forwarding needs a P2P server, and none matches this location and plan"))
		}
	}
	if len(cands) == 0 {
		return fail(errNoServer(sel))
	}
	chosen := cands[0]
	var results []ProbeResult
	if sel.Mode == ModeProbe {
		spec := sel.Probe.Normalized()
		pick := sample(cands, spec.SamplePercent, nil)
		if current != "" && !containsServer(pick, current) {
			for _, c := range cands {
				if c.ServerID == current {
					pick = append(pick, c)
				}
			}
		}
		e.logf("probing %d of %d servers in %s for %q", len(pick), len(cands), sel.Country, set)
		results = e.prober.Probe(ctx, pick, spec)
		for _, r := range results {
			if !r.OK {
				e.logf("probe of %s for %q failed: %s", r.Endpoint.Logical, set, r.Error)
			}
		}
		best, switchTo := shouldSwitch(current, results, spec.SwitchMarginPercent)
		e.mu.Lock()
		p.results, p.lastProbe = results, time.Now()
		e.mu.Unlock()
		switch {
		case best.Endpoint.ServerID == "":
			if current != "" {
				return fail(errors.New("no server passed the probe; keeping the current one"))
			}
			e.logf("no server passed the probe for %q; using the best-scored one", set)
		case !switchTo && current != "":
			e.mu.Lock()
			p.err = ""
			e.mu.Unlock()
			return nil
		default:
			chosen = best.Endpoint
		}
	} else if reprobe {
		return nil
	}
	if chosen.ServerID == current {
		e.mu.Lock()
		p.err = ""
		e.mu.Unlock()
		return nil
	}
	sess, err := e.acquire(ctx, r, chosen)
	if err != nil {
		return fail(err)
	}
	r.router.setPath(set, sess)
	e.mu.Lock()
	old := p.sess
	p.sess, p.err = sess, ""
	e.mu.Unlock()
	e.logf("%q now uses %s", set, chosen.Logical)
	if old != nil {
		e.release(r, old, 30*time.Second)
	}
	return nil
}

func containsServer(eps []Endpoint, id string) bool {
	for _, e := range eps {
		if e.ServerID == id {
			return true
		}
	}
	return false
}

// Probe runs a set's probe now and returns the results without switching.
func (e *Engine) Probe(ctx context.Context, sel Selection) ([]ProbeResult, error) {
	if sel.Mode != ModeProbe || sel.Probe == nil {
		return nil, errors.New("this selection has no probe")
	}
	if err := e.ensureAccount(ctx); err != nil {
		return nil, err
	}
	if err := e.ensureProbeCert(ctx); err != nil {
		return nil, err
	}
	logic, err := e.Logicals(ctx, false)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	maxTier, lk := e.st.MaxTier, e.st.Settings.link()
	e.mu.Unlock()
	cands := candidates(logic, sel, lk, maxTier)
	if len(cands) == 0 {
		return nil, errNoServer(sel)
	}
	spec := sel.Probe.Normalized()
	res := e.prober.Probe(ctx, sample(cands, spec.SamplePercent, nil), spec)
	ordered := bestOf(res)
	for _, r := range res {
		if !r.OK {
			ordered = append(ordered, r)
		}
	}
	return ordered, nil
}
