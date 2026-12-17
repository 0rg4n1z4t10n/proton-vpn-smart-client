package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func keypair(t *testing.T) (priv [32]byte, pub []byte) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = priv[31]&127 | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return priv, p
}

// tcpServerBind is a test-only server side of the stream framing: it accepts
// one TCP connection at a time.
type tcpServerBind struct {
	ln        net.Listener
	mu        sync.Mutex
	c         net.Conn
	enc       frameEncoder
	dec       frameDecoder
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
				b.c, b.enc, b.dec = c, frameEncoder{}, frameDecoder{}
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
			c := b.c
			b.mu.Unlock()
			if c == nil {
				if !wait() {
					return 0, net.ErrClosed
				}
				continue
			}
			n, err := b.dec.decode(c, p[0])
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

// startServer runs a WireGuard "VPN server" whose inside is a netstack
// serving HTTP on 10.2.0.1:80. It returns the server public key and endpoint.
func startServer(t *testing.T, transport Transport, clientPub []byte, body string) (string, netip.AddrPort) {
	t.Helper()
	tdev, tnet, err := netstack.CreateNetTUN([]netip.Addr{DNSv4}, nil, 1380)
	if err != nil {
		t.Fatal(err)
	}
	priv, pub := keypair(t)
	var bind conn.Bind
	var ep netip.AddrPort
	switch transport {
	case UDP:
		bind = conn.NewDefaultBind()
	default:
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		bind = &tcpServerBind{ln: ln, have: make(chan struct{}, 1)}
		ep = netip.MustParseAddrPort(ln.Addr().String())
	}
	dev := device.NewDevice(tdev, bind, device.NewLogger(device.LogLevelError, "server: "))
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(priv[:]), hex.EncodeToString(clientPub), ClientIPv4)
	if transport == UDP {
		cfg = fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=%s/32\n", hex.EncodeToString(priv[:]), hex.EncodeToString(clientPub), ClientIPv4)
	}
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	if transport == UDP {
		s, _ := dev.IpcGet()
		var port int
		for _, l := range splitLines(s) {
			fmt.Sscanf(l, "listen_port=%d", &port)
		}
		ep = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	}
	ln, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(DNSv4, 80))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-From", r.RemoteAddr)
		io.WriteString(w, body)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return base64.StdEncoding.EncodeToString(pub), ep
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := range s {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

func TestNetTunnelEndToEnd(t *testing.T) {
	for _, tr := range []Transport{UDP, TCP} {
		t.Run(string(tr), func(t *testing.T) {
			if tr == UDP && runtime.GOOS == "linux" && os.Getenv("SMARTVPN_UDP_TEST") == "" {
				// wireguard-go's batched UDP send fails with EINVAL in some
				// sandboxed Linux kernels; CI runs this on macOS.
				t.Skip("set SMARTVPN_UDP_TEST=1 to run the UDP loopback test on Linux")
			}
			cpriv, cpub := keypair(t)
			spub, ep := startServer(t, tr, cpub, "hello "+string(tr))
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			nt, err := NewNetTunnel(ctx, Config{PrivateKey: cpriv, ServerPublicKey: spub, Endpoint: ep, Transport: tr, ServerName: "test"}, t.Logf)
			if err != nil {
				t.Fatal(err)
			}
			defer nt.Close()
			hc := &http.Client{Transport: &http.Transport{DialContext: nt.DialContext}, Timeout: 10 * time.Second}
			for i := 0; i < 3; i++ {
				resp, err := hc.Get("http://10.2.0.1/")
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if string(b) != "hello "+string(tr) {
					t.Fatalf("body %q", b)
				}
				if got := resp.Header.Get("X-Seen-From"); got == "" || netip.MustParseAddrPort(got).Addr() != ClientIPv4 {
					t.Fatalf("server saw %q", got)
				}
			}
			rx, tx, last := nt.Stats()
			if rx == 0 || tx == 0 || last.IsZero() {
				t.Fatalf("stats rx=%d tx=%d last=%v", rx, tx, last)
			}
		})
	}
}

func TestFramingRoundTrip(t *testing.T) {
	var enc frameEncoder
	var dec frameDecoder
	msgs := [][]byte{
		append([]byte{1, 0, 0, 0}, make([]byte, 144)...), // handshake init
	}
	for c := uint64(0); c < 5; c++ {
		m := make([]byte, 16+32)
		copy(m, []byte{4, 0, 0, 0, 9, 9, 9, 9})
		m[8] = byte(c)
		m[20] = byte(c + 100)
		msgs = append(msgs, m)
	}
	var stream []byte
	for _, m := range msgs {
		stream = enc.encode(stream, m)
	}
	r := &byteReader{b: stream}
	buf := make([]byte, 2048)
	compressed := 0
	for i, want := range msgs {
		n, err := dec.decode(r, buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != string(want) {
			t.Fatalf("msg %d mismatch", i)
		}
	}
	for i := 0; i+1 < len(stream); {
		size := int(stream[i]&0x3f)<<8 | int(stream[i+1])
		if stream[i]>>6 == frameData {
			compressed++
		}
		i += 2 + size
	}
	if compressed != 4 {
		t.Fatalf("expected 4 compressed frames, got %d", compressed)
	}
}

type byteReader struct{ b []byte }

func (r *byteReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
