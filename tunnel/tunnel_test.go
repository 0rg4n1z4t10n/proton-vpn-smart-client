package tunnel

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func keypair(t *testing.T) ([32]byte, []byte) {
	t.Helper()
	priv, pub, err := NewTestKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

// startServer runs a test server whose inside serves HTTP on 10.2.0.1:80.
func startServer(t *testing.T, transport Transport, clientPub []byte, body string) (string, netip.AddrPort) {
	t.Helper()
	s, err := NewTestServer(transport, clientPub)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	ln, err := s.Net.ListenTCPAddrPort(netip.AddrPortFrom(DNSv4, 80))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-From", r.RemoteAddr)
		io.WriteString(w, body)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return s.PublicKey, s.Endpoint
}

func TestNetTunnelEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		tr        Transport
		protected bool
	}{{UDP, false}, {UDP, true}, {TCP, false}, {TCP, true}} {
		tr := tc.tr
		name := string(tr)
		if tc.protected {
			name += "-protected"
		}
		t.Run(name, func(t *testing.T) {
			if tr == UDP && !tc.protected && runtime.GOOS == "linux" && os.Getenv("SMARTVPN_UDP_TEST") == "" {
				// wireguard-go's batched UDP send fails with EINVAL in some
				// sandboxed Linux kernels; CI runs this on macOS.
				t.Skip("set SMARTVPN_UDP_TEST=1 to run the UDP loopback test on Linux")
			}
			cpriv, cpub := keypair(t)
			spub, ep := startServer(t, tr, cpub, "hello "+string(tr))
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cfg := Config{PrivateKey: cpriv, ServerPublicKey: spub, Endpoint: ep, Transport: tr, ServerName: "test"}
			var protected atomic.Int32
			var protect ProtectSocket
			if tc.protected {
				protect = func(int) int { protected.Add(1); return 0 }
			}
			nt, err := newNetTunnel(ctx, cfg, protect, TestLogf(t))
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
			if tc.protected && protected.Load() == 0 {
				t.Fatal("protect was never called")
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
