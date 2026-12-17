package tunnel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// TestServer is an in-process WireGuard server for tests. Its inside is a
// user-space network stack with Proton's tunnel DNS address (10.2.0.1), so a
// test can listen there for HTTP or DNS. It speaks UDP or Proton's TCP
// framing (TLS is not served: the client's TLS layer needs a real
// certificate-free handshake partner, which tests reach over TCP instead).
type TestServer struct {
	PublicKey string // base64
	Endpoint  netip.AddrPort
	Net       *netstack.Net
	close     []func()
}

// Close stops the server.
func (s *TestServer) Close() {
	for i := len(s.close) - 1; i >= 0; i-- {
		s.close[i]()
	}
}

// NewTestKey returns a random X25519 key pair.
func NewTestKey() (priv [32]byte, pub []byte, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	pub, err = curve25519.X25519(priv[:], curve25519.Basepoint)
	return
}

// NewTestServer starts a server that accepts the given client key.
func NewTestServer(transport Transport, clientPub []byte) (*TestServer, error) {
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{DNSv4}, nil, 1380)
	if err != nil {
		return nil, err
	}
	priv, pub, err := NewTestKey()
	if err != nil {
		return nil, err
	}
	s := &TestServer{PublicKey: base64.StdEncoding.EncodeToString(pub), Net: tnet}
	var bind conn.Bind
	switch transport {
	case UDP:
		// The simple bind avoids batched sends, which some sandboxed Linux
		// kernels reject.
		bind = &protectedUDPBind{protect: func(int) int { return 0 }}
	case TCP:
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		s.close = append(s.close, func() { ln.Close() })
		bind = &tcpServerBind{ln: ln, have: make(chan struct{}, 1)}
		s.Endpoint = netip.MustParseAddrPort(ln.Addr().String())
	default:
		return nil, fmt.Errorf("test server does not serve %q", transport)
	}
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelError, "server: "))
	cfg := fmt.Sprintf("private_key=%s\n", hex.EncodeToString(priv[:]))
	if transport == UDP {
		cfg += "listen_port=0\n"
	}
	cfg += fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(clientPub), ClientIPv4)
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		s.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		s.Close()
		return nil, err
	}
	s.close = append(s.close, dev.Close)
	if transport == UDP {
		st, _ := dev.IpcGet()
		var port int
		for _, l := range strings.Split(st, "\n") {
			fmt.Sscanf(l, "listen_port=%d", &port)
		}
		s.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	}
	return s, nil
}

// tcpServerBind is the test server side of the stream framing: it accepts
// one TCP connection at a time.
type tcpServerBind struct {
	ln        net.Listener
	mu        sync.Mutex
	c         net.Conn
	enc       frameEncoder
	dec       *frameDecoder // one per connection, so a new accept never touches a decoder in use
	ep        *streamEndpoint
	have      chan struct{}
	done      chan struct{}
	accepting sync.Once
}

func (b *tcpServerBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.done = make(chan struct{})
	done := b.done
	b.mu.Unlock()
	b.accepting.Do(func() {
		go func() {
			for {
				c, err := b.ln.Accept()
				if err != nil {
					return
				}
				b.mu.Lock()
				if b.c != nil {
					b.c.Close()
				}
				b.c, b.enc, b.dec = c, frameEncoder{}, &frameDecoder{}
				b.ep = &streamEndpoint{dst: netip.MustParseAddrPort(c.RemoteAddr().String())}
				b.mu.Unlock()
				select {
				case b.have <- struct{}{}:
				default:
				}
			}
		}()
	})
	wait := func() bool {
		select {
		case <-b.have:
			return true
		case <-done:
			return false
		}
	}
	recv := func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			b.mu.Lock()
			c, dec := b.c, b.dec
			b.mu.Unlock()
			if c == nil {
				if !wait() {
					return 0, net.ErrClosed
				}
				continue
			}
			n, err := dec.decode(c, p[0])
			if err != nil {
				b.mu.Lock()
				if b.c == c {
					b.c = nil
				}
				b.mu.Unlock()
				select {
				case <-done:
					return 0, net.ErrClosed
				default:
				}
				continue
			}
			sizes[0] = n
			b.mu.Lock()
			eps[0] = b.ep
			b.mu.Unlock()
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{recv}, 0, nil
}

func (b *tcpServerBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.done != nil {
		select {
		case <-b.done:
		default:
			close(b.done)
		}
	}
	if b.c != nil {
		b.c.Close()
		b.c = nil
	}
	return nil
}
func (b *tcpServerBind) SetMark(uint32) error { return nil }
func (b *tcpServerBind) BatchSize() int       { return 1 }
func (b *tcpServerBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return &streamEndpoint{dst: netip.MustParseAddrPort(s)}, nil
}
func (b *tcpServerBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return net.ErrClosed
	}
	var out []byte
	for _, m := range bufs {
		out = b.enc.encode(out, m)
	}
	_, err := b.c.Write(out)
	return err
}
