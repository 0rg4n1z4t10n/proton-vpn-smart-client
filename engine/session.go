package engine

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/openvpn"
	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// session is one tunnel to one server, WireGuard or OpenVPN, shared by
// every path that uses that server.
type session struct {
	key  string
	ep   Endpoint
	addr netip.AddrPort
	cfg  tunnel.Config // WireGuard only
	vt   *vtun
	dev  *tunnel.Device
	ov   *ovpnLink
	refs int
}

func (s *session) push(pkt []byte) {
	if s.ov != nil {
		s.ov.push(pkt)
		return
	}
	s.vt.push(append([]byte(nil), pkt...))
}

func (s *session) close() {
	switch {
	case s.ov != nil:
		s.ov.c.Close()
	case s.dev != nil:
		s.dev.Close()
	default:
		s.vt.Close()
	}
}

func (s *session) stats() (rx, tx uint64, last time.Time) {
	switch {
	case s.ov != nil:
		return s.ov.c.Stats()
	case s.dev != nil:
		return s.dev.Stats()
	}
	return 0, 0, time.Time{}
}

func sessionKey(cfg tunnel.Config) string {
	return fmt.Sprintf("%s|%s|%s", cfg.ServerPublicKey, cfg.Endpoint, cfg.Transport)
}

// acquire returns a running session to ep, starting one if needed.
func (e *Engine) acquire(ctx context.Context, r *running, ep Endpoint) (*session, error) {
	var s *session
	var ocfg openvpn.Config
	if e.Settings().protocol() == ProtoOpenVPN {
		k, _ := e.keyPair()
		e.mu.Lock()
		cert := e.st.Cert
		e.mu.Unlock()
		var err error
		if ocfg, err = e.ovpnConfig(k, cert, ep); err != nil {
			return nil, err
		}
		s = &session{key: ovpnKey(ocfg), ep: ep, addr: ocfg.Remote}
	} else {
		cfg := e.tunnelConfig(ep)
		s = &session{key: sessionKey(cfg), ep: ep, addr: cfg.Endpoint, cfg: cfg}
	}
	e.mu.Lock()
	if other, ok := r.sessions[s.key]; ok {
		other.refs++
		e.mu.Unlock()
		return other, nil
	}
	e.mu.Unlock()

	hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if s.cfg.ServerPublicKey == "" && ocfg.Remote.IsValid() {
		c, err := openvpn.Dial(hctx, ocfg)
		if err != nil {
			return nil, fmt.Errorf("connect to %s: %w", ep.Logical, err)
		}
		s.ov = &ovpnLink{c: c, nat: newAddrNAT(c.Pushed())}
		go s.ov.pump(r.router.Inbound)
	} else {
		s.vt = newVTun(tunnel.MTUFor(s.cfg), r.router.Inbound)
		kick := func() {
			// Any packet makes WireGuard start a handshake; this one is an
			// empty UDP datagram to the discard port of the tunnel's DNS host.
			s.vt.push(udp4Packet(netip.AddrPortFrom(tunnel.ClientIPv4, 9), netip.AddrPortFrom(tunnel.DNSv4, 9), nil))
		}
		dev, err := tunnel.NewDevice(hctx, s.cfg, s.vt, e.opts.Protect, e.opts.Logf, kick)
		if err != nil {
			return nil, fmt.Errorf("connect to %s: %w", ep.Logical, err)
		}
		s.dev = dev
	}
	key := s.key
	e.mu.Lock()
	defer e.mu.Unlock()
	if other, ok := r.sessions[key]; ok {
		// Another path started the same session meanwhile.
		other.refs++
		go s.close()
		return other, nil
	}
	if r.ctx.Err() != nil {
		go s.close()
		return nil, r.ctx.Err()
	}
	s.refs = 1
	r.sessions[key] = s
	return s, nil
}

// release drops one reference after grace, closing the session when unused.
// The grace period lets packets already in flight on the old server drain.
func (e *Engine) release(r *running, s *session, grace time.Duration) {
	do := func() {
		e.mu.Lock()
		s.refs--
		last := s.refs <= 0 && r.sessions[s.key] == s
		if last {
			delete(r.sessions, s.key)
		}
		e.mu.Unlock()
		if last {
			s.close()
		}
	}
	if grace <= 0 {
		do()
		return
	}
	go func() {
		select {
		case <-time.After(grace):
		case <-r.ctx.Done():
		}
		do()
	}()
}
