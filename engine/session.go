package engine

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/t0rr3sp3dr0/proton-vpn-smart-client/tunnel"
)

// session is one WireGuard tunnel to one server, shared by every path that
// uses that server.
type session struct {
	key  string
	ep   Endpoint
	cfg  tunnel.Config
	vt   *vtun
	dev  *tunnel.Device
	refs int
}

func (s *session) push(pkt []byte) { s.vt.push(append([]byte(nil), pkt...)) }

func (s *session) close() {
	if s.dev != nil {
		s.dev.Close()
	} else {
		s.vt.Close()
	}
}

func sessionKey(cfg tunnel.Config) string {
	return fmt.Sprintf("%s|%s|%s", cfg.ServerPublicKey, cfg.Endpoint, cfg.Transport)
}

// acquire returns a running session to ep, starting one if needed.
func (e *Engine) acquire(ctx context.Context, r *running, ep Endpoint) (*session, error) {
	cfg := e.tunnelConfig(ep)
	key := sessionKey(cfg)
	e.mu.Lock()
	if s, ok := r.sessions[key]; ok {
		s.refs++
		e.mu.Unlock()
		return s, nil
	}
	e.mu.Unlock()

	s := &session{key: key, ep: ep, cfg: cfg}
	s.vt = newVTun(tunnel.MTUFor(cfg), r.router.Inbound)
	kick := func() {
		// Any packet makes WireGuard start a handshake; this one is an
		// empty UDP datagram to the discard port of the tunnel's DNS host.
		s.vt.push(udp4Packet(netip.AddrPortFrom(tunnel.ClientIPv4, 9), netip.AddrPortFrom(tunnel.DNSv4, 9), nil))
	}
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	dev, err := tunnel.NewDevice(hctx, cfg, s.vt, e.opts.Protect, e.opts.Logf, kick)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", ep.Logical, err)
	}
	s.dev = dev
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
