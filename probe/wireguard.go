package probe

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/0rg4n1z4t10n/proton-vpn-smart-client/tunnel"
)

// WireGuardConnector opens a user space WireGuard tunnel (tunnel.NetTunnel)
// per candidate with one certified key. Nothing on the host changes, so it
// needs no root and no system VPN.
//
// A WireGuard server knows a key as one peer with one address, so two
// tunnels to the same server with the same key would take the peer from each
// other. The connector therefore keeps at most one tunnel per server open at
// a time (other domain sets probing the same server wait their turn), and
// spaces reopenings out: the server drops a handshake whose timestamp is not
// newer than the last one it saw, and timestamps are only precise to ~16ms.
// For the same reason the live VPN connection must use a different key than
// the probes.
type WireGuardConnector struct {
	PrivateKey [32]byte
	Logf       func(format string, args ...any)

	mu      sync.Mutex
	servers map[string]*serverSlot
}

type serverSlot struct {
	sync.Mutex
	closed time.Time
}

// reopenGap is the minimum time between closing a tunnel and opening the next
// one to the same server.
const reopenGap = 50 * time.Millisecond

func (w *WireGuardConnector) slot(peer string) *serverSlot {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.servers == nil {
		w.servers = map[string]*serverSlot{}
	}
	s := w.servers[peer]
	if s == nil {
		s = &serverSlot{}
		w.servers[peer] = s
	}
	return s
}

// lock waits until no other tunnel to the server is open, or ctx ends.
func (s *serverSlot) lock(ctx context.Context) error {
	for !s.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if wait := reopenGap - time.Since(s.closed); wait > 0 {
		select {
		case <-ctx.Done():
			s.Unlock()
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil
}

func (s *serverSlot) release() {
	s.closed = time.Now()
	s.Unlock()
}

type wgLink struct {
	t         *tunnel.NetTunnel
	handshake time.Duration
	slot      *serverSlot
	once      sync.Once
}

func (l *wgLink) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return l.t.DialContext(ctx, network, address)
}

func (l *wgLink) HandshakeTime() time.Duration { return l.handshake }

func (l *wgLink) Close() {
	l.once.Do(func() {
		l.t.Close()
		l.slot.release()
	})
}

// Connect implements Connector.
func (w *WireGuardConnector) Connect(ctx context.Context, c Candidate, spec *Spec) (Link, error) {
	tr, err := ParseTransport(spec.Transport)
	if err != nil {
		return nil, err
	}
	ep, err := EndpointFor(c, spec, tr)
	if err != nil {
		return nil, err
	}
	if b, err := base64.StdEncoding.DecodeString(c.Physical.X25519PublicKey); err != nil || len(b) != 32 {
		return nil, fmt.Errorf("server %s: no valid WireGuard public key", c.Logical.Name)
	}
	slot := w.slot(c.Physical.X25519PublicKey)
	if err := slot.lock(ctx); err != nil {
		return nil, err
	}
	hctx, cancel := context.WithTimeout(ctx, spec.HandshakeTimeout.D())
	defer cancel()
	start := time.Now()
	t, err := tunnel.NewNetTunnel(hctx, tunnel.Config{
		PrivateKey:      w.PrivateKey,
		ServerPublicKey: c.Physical.X25519PublicKey,
		Endpoint:        ep,
		Transport:       tr,
		ServerName:      c.Logical.Name,
	}, w.Logf)
	if err != nil {
		slot.release()
		if hctx.Err() != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("no WireGuard handshake within %s", spec.HandshakeTimeout.D())
		}
		return nil, err
	}
	return &wgLink{t: t, handshake: time.Since(start), slot: slot}, nil
}
