package tunnel

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"syscall"

	"golang.zx2c4.com/wireguard/conn"
)

// newUDPBind returns wireguard-go's batched UDP bind, or, when sockets must
// be protected (pinned to the physical interface), a simple bind whose
// socket goes through protect first.
func newUDPBind(protect ProtectSocket) conn.Bind {
	if protect == nil {
		return conn.NewDefaultBind()
	}
	return &protectedUDPBind{protect: protect}
}

type udpEndpoint struct{ dst netip.AddrPort }

func (e *udpEndpoint) ClearSrc()           {}
func (e *udpEndpoint) SrcToString() string { return "" }
func (e *udpEndpoint) DstToString() string { return e.dst.String() }
func (e *udpEndpoint) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *udpEndpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *udpEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

type protectedUDPBind struct {
	protect ProtectSocket
	mu      sync.Mutex
	c       *net.UDPConn
}

func (b *protectedUDPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var perr error
		err := rc.Control(func(fd uintptr) {
			if b.protect(int(fd)) != 0 {
				perr = syscall.EINVAL
			}
		})
		if err != nil {
			return err
		}
		return perr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("0.0.0.0", itoa(int(port))))
	if err != nil {
		return nil, 0, err
	}
	c := pc.(*net.UDPConn)
	b.mu.Lock()
	b.c = c
	b.mu.Unlock()
	recv := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, addr, err := c.ReadFromUDPAddrPort(packets[0])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		eps[0] = &udpEndpoint{dst: netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *protectedUDPBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.c == nil {
		return nil
	}
	err := b.c.Close()
	b.c = nil
	return err
}

func (b *protectedUDPBind) SetMark(uint32) error { return nil }
func (b *protectedUDPBind) BatchSize() int       { return 1 }

func (b *protectedUDPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &udpEndpoint{dst: ap}, nil
}

func (b *protectedUDPBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	c := b.c
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	dst := ep.(*udpEndpoint).dst
	for _, m := range bufs {
		if _, err := c.WriteToUDPAddrPort(m, dst); err != nil {
			return err
		}
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
