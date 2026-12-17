package openvpn

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

// transport carries whole OpenVPN packets: one per datagram over UDP, or
// each prefixed with a 16-bit length over TCP.
type transport interface {
	send(b []byte) error
	recv(buf []byte) (int, error)
	close() error
}

type udpTransport struct{ c net.Conn }

func (t *udpTransport) send(b []byte) error {
	_, err := t.c.Write(b)
	return err
}

func (t *udpTransport) recv(buf []byte) (int, error) { return t.c.Read(buf) }
func (t *udpTransport) close() error                 { return t.c.Close() }

type tcpTransport struct {
	c   net.Conn
	r   *bufio.Reader
	wmu sync.Mutex
}

func newTCPTransport(c net.Conn) *tcpTransport {
	return &tcpTransport{c: c, r: bufio.NewReaderSize(c, 64<<10)}
}

func (t *tcpTransport) send(b []byte) error {
	if len(b) > 0xffff {
		return errors.New("openvpn: packet too large")
	}
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame, uint16(len(b)))
	copy(frame[2:], b)
	t.wmu.Lock()
	defer t.wmu.Unlock()
	_, err := t.c.Write(frame)
	return err
}

func (t *tcpTransport) recv(buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(t.r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > len(buf) {
		if _, err := t.r.Discard(n); err != nil {
			return 0, err
		}
		return 0, nil
	}
	if _, err := io.ReadFull(t.r, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func (t *tcpTransport) close() error { return t.c.Close() }
