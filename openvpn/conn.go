// Package openvpn is an OpenVPN client for Proton's servers: tls-crypt
// on the control channel, a TLS client certificate, and an AEAD data
// channel over UDP or TCP. It speaks only the subset Proton uses.
package openvpn

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config describes one connection.
type Config struct {
	Remote netip.AddrPort
	TCP    bool
	// CA verifies the server; Proton's root when nil.
	CA *x509.CertPool
	// Certificate is the client certificate and key.
	Certificate tls.Certificate
	// ServerName, when set, must be the server certificate's name, as
	// verify-x509-name does in Proton's configurations.
	ServerName string
	// TLSCrypt wraps the control channel; Proton's key when nil.
	TLSCrypt *StaticKey
	// Dial opens the outer socket; net.Dialer when nil.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)
	// Platform names the client OS to the server (IV_PLAT).
	Platform string
	// Logf, when set, receives progress messages.
	Logf func(format string, args ...any)
	// noEKM makes the client ask for the older key derivation (tests).
	noEKM bool
}

// Pushed is the network setup the server sends.
type Pushed struct {
	IPv4    netip.Prefix // our address and the tunnel subnet
	IPv6    netip.Prefix
	Gateway netip.Addr
	DNS     []netip.Addr
	MTU     int
	PeerID  int // -1 when the server uses P_DATA_V1
	Cipher  string
	EKM     bool
	Ping    time.Duration
	Restart time.Duration
	Raw     string
}

// ErrClosed is returned after Close.
var ErrClosed = errors.New("openvpn: connection closed")

// Conn is an established OpenVPN tunnel carrying IP packets.
type Conn struct {
	cfg    Config
	tr     transport
	tc     *tlsCrypt
	logf   func(string, ...any)
	pushed Pushed

	localSID  [8]byte
	remoteSID [8]byte
	haveSID   bool

	mu   sync.Mutex
	cond *sync.Cond
	keys map[byte]*keyState
	cur  *keyState // sends data
	err  error

	in      chan []byte
	done    chan struct{}
	once    sync.Once
	lastRx  atomic.Int64
	lastTx  atomic.Int64
	rxBytes atomic.Uint64
	txBytes atomic.Uint64
}

// Dial connects, authenticates and fetches the pushed settings.
func Dial(ctx context.Context, cfg Config) (*Conn, error) {
	if cfg.CA == nil {
		cfg.CA = ProtonCA()
	}
	key := ProtonTLSCrypt()
	if cfg.TLSCrypt != nil {
		key = *cfg.TLSCrypt
	}
	tc, err := newTLSCrypt(key, false)
	if err != nil {
		return nil, err
	}
	dial := cfg.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	network := "udp"
	if cfg.TCP {
		network = "tcp"
	}
	nc, err := dial(ctx, network, cfg.Remote.String())
	if err != nil {
		return nil, err
	}
	var tr transport = &udpTransport{c: nc}
	if cfg.TCP {
		tr = newTCPTransport(nc)
	}
	c := &Conn{cfg: cfg, tr: tr, tc: tc, keys: map[byte]*keyState{}, in: make(chan []byte, 1024), done: make(chan struct{})}
	c.logf = cfg.Logf
	if c.logf == nil {
		c.logf = func(string, ...any) {}
	}
	c.cond = sync.NewCond(&c.mu)
	if _, err := rand.Read(c.localSID[:]); err != nil {
		return nil, err
	}
	now := time.Now().UnixNano()
	c.lastRx.Store(now)
	c.lastTx.Store(now)
	go c.readLoop()
	go c.timerLoop()

	stop := context.AfterFunc(ctx, func() { c.fail(ctx.Err()) })
	defer stop()
	if err := c.handshake(ctx); err != nil {
		c.fail(err)
		c.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("openvpn handshake with %s: %w", cfg.Remote, ctx.Err())
		}
		return nil, fmt.Errorf("openvpn handshake with %s: %w", cfg.Remote, err)
	}
	go c.pingLoop()
	return c, nil
}

func (c *Conn) handshake(ctx context.Context) error {
	c.mu.Lock()
	k := newKeyState(c, 0)
	c.keys[0] = k
	if err := k.sendReliableLocked(opHardResetClientV2, nil); err != nil {
		c.mu.Unlock()
		return err
	}
	for !k.peerUp && c.err == nil {
		c.cond.Wait()
	}
	err := c.err
	c.mu.Unlock()
	if err != nil {
		return err
	}
	tconn, err := c.negotiate(ctx, k)
	if err != nil {
		return err
	}
	msgs := make(chan string, 16)
	go readMessages(tconn, msgs)
	pushed, err := c.pull(ctx, tconn, msgs)
	if err != nil {
		return err
	}
	c.pushed = pushed
	if err := c.install(k, tconn); err != nil {
		return err
	}
	go c.controlLoop(k, msgs)
	c.logf("openvpn: connected to %s, address %s, cipher %s", c.cfg.Remote, pushed.IPv4, pushed.Cipher)
	return nil
}

// negotiate runs TLS and the key method 2 exchange on a key state.
func (c *Conn) negotiate(ctx context.Context, k *keyState) (*tls.Conn, error) {
	tcfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by verifyServer
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &c.cfg.Certificate, nil
		},
		VerifyPeerCertificate: c.verifyServer,
	}
	tconn := tls.Client(pipe{k}, tcfg)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	if _, err := rand.Read(k.local.preMaster[:]); err != nil {
		return nil, err
	}
	rand.Read(k.local.random1[:])
	rand.Read(k.local.random2[:])
	if _, err := tconn.Write(c.keyMethodMessage(k)); err != nil {
		return nil, err
	}
	buf := make([]byte, 32<<10)
	n, err := readCtx(ctx, tconn, buf)
	if err != nil {
		return nil, fmt.Errorf("key exchange: %w", err)
	}
	m := buf[:n]
	if len(m) < 4+1+64 || m[4] != 2 {
		return nil, errors.New("key exchange: unexpected server message")
	}
	copy(k.remote.random1[:], m[5:37])
	copy(k.remote.random2[:], m[37:69])
	return tconn, nil
}

// verifyServer checks the server chains to the CA and is a TLS server,
// as remote-cert-tls server does, and has the expected name if one is set.
func (c *Conn) verifyServer(raw [][]byte, _ [][]*x509.Certificate) error {
	if len(raw) == 0 {
		return errors.New("server sent no certificate")
	}
	certs := make([]*x509.Certificate, len(raw))
	for i, r := range raw {
		cert, err := x509.ParseCertificate(r)
		if err != nil {
			return err
		}
		certs[i] = cert
	}
	inter := x509.NewCertPool()
	for _, cert := range certs[1:] {
		inter.AddCert(cert)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: c.cfg.CA, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return err
	}
	if n := c.cfg.ServerName; n != "" && !strings.EqualFold(certs[0].Subject.CommonName, n) && certs[0].VerifyHostname(n) != nil {
		return fmt.Errorf("server certificate is for %q, not %s", certs[0].Subject.CommonName, n)
	}
	return nil
}

func (c *Conn) keyMethodMessage(k *keyState) []byte {
	var b bytes.Buffer
	b.Write([]byte{0, 0, 0, 0, 2})
	b.Write(k.local.preMaster[:])
	b.Write(k.local.random1[:])
	b.Write(k.local.random2[:])
	proto := "UDPv4"
	if c.cfg.TCP {
		proto = "TCPv4_CLIENT"
	}
	writeString(&b, "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto "+proto+",cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-client")
	b.Write([]byte{0, 0, 0, 0}) // no username, no password
	ivProto := 2                // P_DATA_V2
	if !c.cfg.noEKM {
		ivProto |= 8 // keys from the TLS exporter
	}
	plat := c.cfg.Platform
	if plat == "" {
		plat = "mac"
	}
	writeString(&b, fmt.Sprintf("IV_VER=2.6.0\nIV_PLAT=%s\nIV_PROTO=%d\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nIV_TCPNL=1\nIV_GUI_VER=SmartVPN\n", plat, ivProto))
	return b.Bytes()
}

// writeString writes an OpenVPN string: 16-bit length including the
// terminating NUL, then the bytes and the NUL.
func writeString(b *bytes.Buffer, s string) {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(s)+1))
	b.Write(l[:])
	b.WriteString(s)
	b.WriteByte(0)
}

// readCtx reads once from a TLS connection, giving up with ctx.
func readCtx(ctx context.Context, t *tls.Conn, buf []byte) (int, error) {
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, err := t.Read(buf)
		ch <- res{n, err}
	}()
	select {
	case r := <-ch:
		return r.n, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

// pull asks for and parses the pushed settings. msgs carries the
// server's control messages.
func (c *Conn) pull(ctx context.Context, t *tls.Conn, msgs <-chan string) (Pushed, error) {
	var opts []string
	ask := time.NewTicker(3 * time.Second)
	defer ask.Stop()
	if _, err := t.Write([]byte("PUSH_REQUEST\x00")); err != nil {
		return Pushed{}, err
	}
	for {
		select {
		case <-ctx.Done():
			return Pushed{}, ctx.Err()
		case <-ask.C:
			if _, err := t.Write([]byte("PUSH_REQUEST\x00")); err != nil {
				return Pushed{}, err
			}
		case m, ok := <-msgs:
			if !ok {
				return Pushed{}, errKeyClosed
			}
			switch {
			case strings.HasPrefix(m, "PUSH_REPLY"):
				opts = append(opts, splitOptions(strings.TrimPrefix(m, "PUSH_REPLY"))...)
				if pushDone(opts) {
					return parsePush(opts)
				}
			case strings.HasPrefix(m, "AUTH_FAILED"):
				return Pushed{}, fmt.Errorf("server refused the certificate: %s", m)
			case strings.HasPrefix(m, "RESTART"), strings.HasPrefix(m, "HALT"):
				return Pushed{}, fmt.Errorf("server ended the session: %s", m)
			default:
				c.logf("openvpn: server says %q", m)
			}
		}
	}
}

// readMessages splits a key state's TLS stream into NUL-terminated
// control messages until the stream ends.
func readMessages(t *tls.Conn, out chan<- string) {
	defer close(out)
	var acc []byte
	buf := make([]byte, 32<<10)
	for {
		n, err := t.Read(buf)
		if err != nil {
			return
		}
		acc = append(acc, buf[:n]...)
		for {
			i := bytes.IndexByte(acc, 0)
			if i < 0 {
				break
			}
			out <- string(acc[:i])
			acc = acc[i+1:]
		}
	}
}
