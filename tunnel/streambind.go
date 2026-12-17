package tunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.zx2c4.com/wireguard/conn"
)

// Stream framing used by Proton's WireGuard-over-TCP/TLS servers.
//
// Every WireGuard datagram is sent as a 2-byte header followed by a payload.
// The header's top two bits are the frame kind and the low 14 bits the
// payload length (big endian):
//
//	kind 0 (full): payload is the complete WireGuard message.
//	kind 2 (data): payload is a transport-data message without its 16-byte
//	               header; the header is the previous data header with its
//	               64-bit little-endian counter plus one.
const (
	frameFull     = 0
	frameData     = 2
	wgDataHdrLen  = 16
	wgDataIdxLen  = 8 // type (4 bytes) + receiver index (4 bytes)
	maxFrameBytes = 1<<14 - 1
)

var wgDataType = [4]byte{4, 0, 0, 0}

type frameEncoder struct {
	prefix  [wgDataIdxLen]byte
	counter uint64
	valid   bool
}

// encode appends the framed form of msg to dst.
func (e *frameEncoder) encode(dst, msg []byte) []byte {
	if len(msg) >= wgDataHdrLen && [4]byte(msg[:4]) == wgDataType {
		ctr := binary.LittleEndian.Uint64(msg[wgDataIdxLen:wgDataHdrLen])
		if e.valid && [wgDataIdxLen]byte(msg[:wgDataIdxLen]) == e.prefix && ctr == e.counter+1 {
			e.counter = ctr
			body := msg[wgDataHdrLen:]
			dst = append(dst, byte(frameData<<6|len(body)>>8), byte(len(body)))
			return append(dst, body...)
		}
		e.prefix = [wgDataIdxLen]byte(msg[:wgDataIdxLen])
		e.counter = ctr
		e.valid = true
	}
	dst = append(dst, byte(len(msg)>>8&0x3f), byte(len(msg)))
	return append(dst, msg...)
}

type frameDecoder struct {
	prefix  [wgDataIdxLen]byte
	counter uint64 // counter the next compressed frame gets
}

// decode reads one frame from r into buf and returns the WireGuard message length.
func (d *frameDecoder) decode(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	kind := hdr[0] >> 6
	size := int(hdr[0]&0x3f)<<8 | int(hdr[1])
	switch kind {
	case frameFull:
		if size > len(buf) {
			return 0, fmt.Errorf("frame of %d bytes exceeds buffer", size)
		}
		if _, err := io.ReadFull(r, buf[:size]); err != nil {
			return 0, err
		}
		if size >= wgDataHdrLen && [4]byte(buf[:4]) == wgDataType {
			d.prefix = [wgDataIdxLen]byte(buf[:wgDataIdxLen])
			d.counter = binary.LittleEndian.Uint64(buf[wgDataIdxLen:wgDataHdrLen])
		}
		d.counter++
		return size, nil
	case frameData:
		if size+wgDataHdrLen > len(buf) {
			return 0, fmt.Errorf("frame of %d bytes exceeds buffer", size)
		}
		copy(buf, d.prefix[:])
		binary.LittleEndian.PutUint64(buf[wgDataIdxLen:wgDataHdrLen], d.counter)
		if _, err := io.ReadFull(r, buf[wgDataHdrLen:wgDataHdrLen+size]); err != nil {
			return 0, err
		}
		d.counter++
		return size + wgDataHdrLen, nil
	default:
		return 0, fmt.Errorf("unknown frame kind %d", kind)
	}
}

// streamEndpoint is the single remote of a stream bind.
type streamEndpoint struct{ dst netip.AddrPort }

func (e *streamEndpoint) ClearSrc()           {}
func (e *streamEndpoint) SrcToString() string { return "" }
func (e *streamEndpoint) DstToString() string { return e.dst.String() }
func (e *streamEndpoint) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *streamEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *streamEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

// sniNames are plausible server names for the TLS ClientHello so Stealth
// traffic looks like ordinary HTTPS.
var sniNames = []string{
	"www.google.com", "www.wikipedia.org", "www.microsoft.com", "www.apple.com",
	"www.cloudflare.com", "www.amazon.com", "www.bing.com", "www.yahoo.com",
	"github.com", "www.linkedin.com", "www.reddit.com", "www.office.com",
}

// streamBind carries WireGuard over one TCP or TLS connection, redialing on
// failure.
type streamBind struct {
	useTLS  bool
	protect ProtectSocket
	logf    Logf

	mu      sync.Mutex
	ep      *streamEndpoint
	sc      *streamConn
	gen     uint64 // bumps on every new connection
	closed  bool
	dialing chan struct{} // non-nil while a dial runs
}

// streamConn is one live connection with its own framing state.
type streamConn struct {
	c   net.Conn
	gen uint64
	wmu sync.Mutex
	enc frameEncoder
	dec frameDecoder // used only by the receive goroutine
}

func newStreamBind(useTLS bool, protect ProtectSocket, logf Logf) *streamBind {
	if protect == nil {
		protect = noProtect
	}
	return &streamBind{useTLS: useTLS, protect: protect, logf: logf}
}

func (b *streamBind) log(f string, a ...any) {
	if b.logf != nil {
		b.logf(f, a...)
	}
}

func (b *streamBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	ep := &streamEndpoint{dst: ap}
	b.mu.Lock()
	if b.ep == nil || b.ep.dst != ap {
		b.ep = ep
		b.resetLocked()
	}
	ep = b.ep
	b.mu.Unlock()
	return ep, nil
}

func (b *streamBind) BatchSize() int       { return 1 }
func (b *streamBind) SetMark(uint32) error { return nil }

func (b *streamBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	b.closed = false
	b.mu.Unlock()
	return []conn.ReceiveFunc{b.receive}, 0, nil
}

func (b *streamBind) Close() error {
	b.mu.Lock()
	b.closed = true
	b.resetLocked()
	b.mu.Unlock()
	return nil
}

func (b *streamBind) resetLocked() {
	if b.sc != nil {
		_ = b.sc.c.Close()
		b.sc = nil
	}
}

func (b *streamBind) dial(ep netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Timeout: 7 * time.Second, Control: func(_, _ string, rc syscall.RawConn) error {
		var st int
		if err := rc.Control(func(fd uintptr) { st = b.protect(int(fd)) }); err != nil {
			return err
		}
		if st < 0 {
			return errors.New("could not protect socket")
		}
		return nil
	}}
	c, err := d.Dial("tcp", ep.String())
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
	}
	if !b.useTLS {
		return c, nil
	}
	uc := utls.UClient(c, &utls.Config{
		ServerName:         sniNames[rand.IntN(len(sniNames))],
		InsecureSkipVerify: true, // WireGuard authenticates the server; TLS only disguises.
	}, utls.HelloChrome_Auto)
	_ = uc.SetDeadline(time.Now().Add(7 * time.Second))
	if err := uc.Handshake(); err != nil {
		c.Close()
		return nil, fmt.Errorf("tls handshake: %w", err)
	}
	_ = uc.SetDeadline(time.Time{})
	return uc, nil
}

// current returns the live connection, dialing if needed. Dialing happens
// without the lock so Close never waits on a slow server.
func (b *streamBind) current() (*streamConn, error) {
	for {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return nil, net.ErrClosed
		}
		if b.sc != nil {
			sc := b.sc
			b.mu.Unlock()
			return sc, nil
		}
		if b.ep == nil {
			b.mu.Unlock()
			return nil, errors.New("no endpoint")
		}
		if w := b.dialing; w != nil {
			b.mu.Unlock()
			<-w
			continue
		}
		w := make(chan struct{})
		b.dialing = w
		dst := b.ep.dst
		b.mu.Unlock()

		c, err := b.dial(dst)

		b.mu.Lock()
		b.dialing = nil
		close(w)
		if err != nil {
			b.mu.Unlock()
			b.log("stream dial %s: %v", dst, err)
			return nil, err
		}
		if b.closed || b.ep == nil || b.ep.dst != dst {
			b.mu.Unlock()
			c.Close()
			continue
		}
		b.gen++
		b.sc = &streamConn{c: c, gen: b.gen}
		sc := b.sc
		b.mu.Unlock()
		return sc, nil
	}
}

func (b *streamBind) fail(sc *streamConn, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sc == sc {
		b.log("stream connection lost: %v", err)
		b.resetLocked()
	}
}

func (b *streamBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		sc, err := b.current()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return 0, net.ErrClosed
			}
			time.Sleep(time.Second)
			continue
		}
		n, err := sc.dec.decode(sc.c, packets[0])
		if err != nil {
			b.mu.Lock()
			closed := b.closed
			b.mu.Unlock()
			if closed {
				return 0, net.ErrClosed
			}
			b.fail(sc, err)
			continue
		}
		b.mu.Lock()
		eps[0] = b.ep
		b.mu.Unlock()
		sizes[0] = n
		return 1, nil
	}
}

func (b *streamBind) Send(bufs [][]byte, _ conn.Endpoint) error {
	sc, err := b.current()
	if err != nil {
		return err
	}
	sc.wmu.Lock()
	defer sc.wmu.Unlock()
	out := make([]byte, 0, 1500*len(bufs))
	for _, m := range bufs {
		if len(m) > maxFrameBytes {
			return fmt.Errorf("packet of %d bytes too large for stream", len(m))
		}
		out = sc.enc.encode(out, m)
	}
	if _, err := sc.c.Write(out); err != nil {
		b.fail(sc, err)
		return err
	}
	return nil
}

var _ conn.Bind = (*streamBind)(nil)
