package openvpn

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

// Opcodes (the high five bits of a packet's first byte).
const (
	opControlSoftResetV1  = 3
	opControlV1           = 4
	opAckV1               = 5
	opDataV1              = 6
	opHardResetClientV2   = 7
	opHardResetServerV2   = 8
	opDataV2              = 9
	maxAcksPerPacket      = 4
	sendWindow            = 4
	maxControlPayload     = 1000
	initialRetransmit     = time.Second
	maxRetransmit         = 8 * time.Second
	controlHandshakeLimit = 60 * time.Second
)

type outPacket struct {
	id      uint32
	op      byte
	payload []byte
	sentAt  time.Time
	timeout time.Duration
}

// keyState is one TLS session on the control channel and the data channel
// keys it produces. The first has key id 0; the server starts a new one
// when it renegotiates.
type keyState struct {
	c  *Conn
	id byte

	// Reliable layer, guarded by c.mu.
	nextSend uint32
	unacked  []*outPacket
	nextRecv uint32
	early    map[uint32]inPacket
	acks     []uint32
	rbuf     []byte
	peerUp   bool // the server's reset arrived
	closed   bool

	// Key method 2 material.
	local  keySource
	remote keySource

	// Data channel, set once keys are derived.
	out      *dataCipher
	in       *dataCipher
	outPID   uint32
	replay   replayWindow
	ready    bool
	retireAt time.Time
}

type inPacket struct {
	op      byte
	payload []byte
}

func newKeyState(c *Conn, id byte) *keyState {
	return &keyState{c: c, id: id, early: map[uint32]inPacket{}}
}

// sendReliableLocked queues and transmits a control message. c.mu held.
func (k *keyState) sendReliableLocked(op byte, payload []byte) error {
	p := &outPacket{id: k.nextSend, op: op, payload: payload, timeout: initialRetransmit}
	k.nextSend++
	k.unacked = append(k.unacked, p)
	return k.transmitLocked(p)
}

func (k *keyState) transmitLocked(p *outPacket) error {
	p.sentAt = time.Now()
	return k.c.sendControlLocked(k, p.op, &p.id, p.payload)
}

// takeAcksLocked removes up to maxAcksPerPacket pending acks.
func (k *keyState) takeAcksLocked() []uint32 {
	n := min(len(k.acks), maxAcksPerPacket)
	a := k.acks[:n:n]
	k.acks = k.acks[n:]
	return a
}

// handleLocked processes one control packet for this key state.
func (k *keyState) handleLocked(op byte, acks []uint32, msgID uint32, payload []byte) {
	for _, a := range acks {
		for i, p := range k.unacked {
			if p.id == a {
				k.unacked = append(k.unacked[:i], k.unacked[i+1:]...)
				break
			}
		}
	}
	if op == opAckV1 {
		k.c.cond.Broadcast()
		return
	}
	k.queueAck(msgID)
	switch {
	case msgID < k.nextRecv:
		// Already delivered; the ack above covers a lost ack.
	case msgID-k.nextRecv > 64:
		// Far outside any sane window; drop and let it come again.
	default:
		k.early[msgID] = inPacket{op: op, payload: payload}
		for {
			p, ok := k.early[k.nextRecv]
			if !ok {
				break
			}
			delete(k.early, k.nextRecv)
			k.nextRecv++
			switch p.op {
			case opControlV1:
				k.rbuf = append(k.rbuf, p.payload...)
			case opHardResetServerV2, opControlSoftResetV1:
				k.peerUp = true
			}
		}
	}
	k.c.cond.Broadcast()
}

func (k *keyState) queueAck(id uint32) {
	for _, a := range k.acks {
		if a == id {
			return
		}
	}
	k.acks = append(k.acks, id)
}

// flushAcksLocked sends pending acks in ACK packets.
func (k *keyState) flushAcksLocked() {
	for len(k.acks) > 0 && !k.closed {
		if err := k.c.sendControlLocked(k, opAckV1, nil, nil); err != nil {
			return
		}
	}
}

// retransmitLocked resends what timed out.
func (k *keyState) retransmitLocked(now time.Time) {
	for _, p := range k.unacked {
		if now.Sub(p.sentAt) >= p.timeout {
			p.timeout = min(p.timeout*2, maxRetransmit)
			_ = k.transmitLocked(p)
		}
	}
}

// pipe is the net.Conn crypto/tls runs over: writes become control
// messages and reads return the in-order payload of the server's.
type pipe struct{ k *keyState }

var errKeyClosed = errors.New("openvpn: control channel closed")

func (p pipe) Read(b []byte) (int, error) {
	c := p.k.c
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(p.k.rbuf) == 0 {
		if p.k.closed || c.err != nil {
			return 0, io.EOF
		}
		c.cond.Wait()
	}
	n := copy(b, p.k.rbuf)
	p.k.rbuf = p.k.rbuf[n:]
	return n, nil
}

func (p pipe) Write(b []byte) (int, error) {
	c := p.k.c
	written := 0
	for len(b) > 0 {
		n := min(len(b), maxControlPayload)
		c.mu.Lock()
		for len(p.k.unacked) >= sendWindow && !p.k.closed && c.err == nil {
			c.cond.Wait()
		}
		if p.k.closed || c.err != nil {
			c.mu.Unlock()
			return written, errKeyClosed
		}
		err := p.k.sendReliableLocked(opControlV1, append([]byte(nil), b[:n]...))
		c.mu.Unlock()
		if err != nil {
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

func (p pipe) Close() error {
	c := p.k.c
	c.mu.Lock()
	p.k.closed = true
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

type pipeAddr struct{}

func (pipeAddr) Network() string { return "openvpn" }
func (pipeAddr) String() string  { return "openvpn" }

func (p pipe) LocalAddr() net.Addr                { return pipeAddr{} }
func (p pipe) RemoteAddr() net.Addr               { return pipeAddr{} }
func (p pipe) SetDeadline(t time.Time) error      { return nil }
func (p pipe) SetReadDeadline(t time.Time) error  { return nil }
func (p pipe) SetWriteDeadline(t time.Time) error { return nil }

// encodeControl builds the plaintext body of a control packet (everything
// tls-crypt encrypts): acks, the remote session id when acking, the
// message id and the payload.
func encodeControl(acks []uint32, remoteSID [8]byte, msgID *uint32, payload []byte) []byte {
	b := make([]byte, 0, 1+4*len(acks)+8+4+len(payload))
	b = append(b, byte(len(acks)))
	for _, a := range acks {
		b = binary.BigEndian.AppendUint32(b, a)
	}
	if len(acks) > 0 {
		b = append(b, remoteSID[:]...)
	}
	if msgID != nil {
		b = binary.BigEndian.AppendUint32(b, *msgID)
	}
	return append(b, payload...)
}

var errBadControl = errors.New("openvpn: malformed control packet")

// decodeControl parses a control body.
func decodeControl(op byte, b []byte) (acks []uint32, ackSID [8]byte, msgID uint32, payload []byte, err error) {
	if len(b) < 1 {
		return nil, ackSID, 0, nil, errBadControl
	}
	n := int(b[0])
	b = b[1:]
	if n > 0 {
		if len(b) < 4*n+8 {
			return nil, ackSID, 0, nil, errBadControl
		}
		for i := 0; i < n; i++ {
			acks = append(acks, binary.BigEndian.Uint32(b[4*i:]))
		}
		b = b[4*n:]
		copy(ackSID[:], b[:8])
		b = b[8:]
	}
	if op == opAckV1 {
		return acks, ackSID, 0, nil, nil
	}
	if len(b) < 4 {
		return nil, ackSID, 0, nil, errBadControl
	}
	return acks, ackSID, binary.BigEndian.Uint32(b), b[4:], nil
}
