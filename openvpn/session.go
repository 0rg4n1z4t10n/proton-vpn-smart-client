package openvpn

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"
)

const transitionWindow = 60 * time.Second

// install derives a key state's data channel keys and makes it the one
// that sends.
func (c *Conn) install(k *keyState, t *tls.Conn) error {
	var material [256]byte
	if c.pushed.EKM {
		cs := t.ConnectionState()
		ekm, err := cs.ExportKeyingMaterial("EXPORTER-OpenVPN-datakeys", nil, 256)
		if err != nil {
			return fmt.Errorf("export keys: %w", err)
		}
		copy(material[:], ekm)
	} else {
		c.mu.Lock()
		sid := c.remoteSID
		c.mu.Unlock()
		material = dataKeys(&k.local, &k.remote, c.localSID, sid)
	}
	// The client sends with the first key and receives with the second.
	out, err := newDataCipher(c.pushed.Cipher, material[0:128])
	if err != nil {
		return err
	}
	in, err := newDataCipher(c.pushed.Cipher, material[128:256])
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k.out, k.in, k.ready = out, in, true
	if old := c.cur; old != nil && old != k {
		old.retireAt = time.Now().Add(transitionWindow)
	}
	c.cur = k
	return nil
}

// controlLoop handles control messages after setup.
func (c *Conn) controlLoop(k *keyState, msgs <-chan string) {
	for m := range msgs {
		switch {
		case strings.HasPrefix(m, "RESTART"), strings.HasPrefix(m, "HALT"), strings.HasPrefix(m, "AUTH_FAILED"):
			c.fail(fmt.Errorf("openvpn: server ended the session: %s", m))
			return
		case strings.HasPrefix(m, "PUSH_REPLY"):
			// A late answer to a repeated request.
		default:
			c.logf("openvpn: server says %q", m)
		}
	}
}

// renegotiate runs TLS again on a key state the server started.
func (c *Conn) renegotiate(k *keyState) {
	ctx, cancel := context.WithTimeout(context.Background(), controlHandshakeLimit)
	defer cancel()
	go func() {
		select {
		case <-ctx.Done():
		case <-c.done:
			cancel()
		}
	}()
	t, err := c.negotiate(ctx, k)
	if err == nil {
		err = c.install(k, t)
	}
	if err != nil {
		c.logf("openvpn: renegotiation of key %d failed: %v", k.id, err)
		c.mu.Lock()
		k.closed = true
		if c.keys[k.id] == k {
			delete(c.keys, k.id)
		}
		c.cond.Broadcast()
		c.mu.Unlock()
		return
	}
	msgs := make(chan string, 16)
	go readMessages(t, msgs)
	c.logf("openvpn: renegotiated key %d", k.id)
	c.controlLoop(k, msgs)
}

// sendControlLocked wraps and sends one control packet. c.mu held.
func (c *Conn) sendControlLocked(k *keyState, op byte, msgID *uint32, payload []byte) error {
	acks := k.takeAcksLocked()
	body := encodeControl(acks, c.remoteSID, msgID, payload)
	hdr := make([]byte, 9)
	hdr[0] = op<<3 | k.id
	copy(hdr[1:], c.localSID[:])
	pkt := c.tc.wrap(hdr, body)
	c.lastTx.Store(time.Now().UnixNano())
	return c.tr.send(pkt)
}

func (c *Conn) readLoop() {
	buf := make([]byte, 65536)
	for {
		n, err := c.tr.recv(buf)
		if err != nil {
			c.fail(fmt.Errorf("openvpn: %w", err))
			return
		}
		if n == 0 {
			continue
		}
		pkt := buf[:n]
		op, kid := pkt[0]>>3, pkt[0]&7
		switch op {
		case opDataV1, opDataV2:
			c.handleData(pkt, op, kid)
		case opControlV1, opAckV1, opHardResetServerV2, opControlSoftResetV1:
			c.handleControl(pkt, op, kid)
		}
	}
}

func (c *Conn) handleControl(pkt []byte, op, kid byte) {
	hdr, body, err := c.tc.unwrap(pkt)
	if err != nil {
		return
	}
	var sid [8]byte
	copy(sid[:], hdr[1:9])
	acks, ackSID, msgID, payload, err := decodeControl(op, body)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	if len(acks) > 0 && ackSID != c.localSID {
		return
	}
	if !c.haveSID {
		if op != opHardResetServerV2 {
			return
		}
		c.remoteSID, c.haveSID = sid, true
	} else if sid != c.remoteSID {
		return
	}
	c.lastRx.Store(time.Now().UnixNano())
	k := c.keys[kid]
	if op == opControlSoftResetV1 && (k == nil || k.ready) && c.cur != nil {
		// The server starts a new key: answer with our own reset on it
		// and run TLS again.
		if k != nil {
			k.closed = true
		}
		k = newKeyState(c, kid)
		c.keys[kid] = k
		k.handleLocked(op, acks, msgID, payload)
		_ = k.sendReliableLocked(opControlSoftResetV1, nil)
		go c.renegotiate(k)
		return
	}
	if k == nil {
		return
	}
	k.handleLocked(op, acks, msgID, payload)
	k.flushAcksLocked()
}

func (c *Conn) handleData(pkt []byte, op, kid byte) {
	c.mu.Lock()
	k := c.keys[kid]
	c.mu.Unlock()
	if k == nil || !k.ready {
		return
	}
	headLen := 1
	if op == opDataV2 {
		headLen = 4
	}
	pid, plain, err := k.in.open(pkt, headLen)
	if err != nil {
		return
	}
	c.mu.Lock()
	ok := k.replay.accept(pid)
	c.mu.Unlock()
	if !ok {
		return
	}
	c.lastRx.Store(time.Now().UnixNano())
	if len(plain) == len(pingMagic) && string(plain) == string(pingMagic) {
		return
	}
	if len(plain) == 0 {
		return
	}
	c.rxBytes.Add(uint64(len(plain)))
	select {
	case c.in <- plain:
	default:
	}
}

// timerLoop retransmits control packets, retires old keys and notices a
// dead server.
func (c *Conn) timerLoop() {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			c.mu.Lock()
			for id, k := range c.keys {
				k.retransmitLocked(now)
				if !k.retireAt.IsZero() && now.After(k.retireAt) {
					k.closed = true
					delete(c.keys, id)
				}
			}
			restart := c.pushed.Restart
			c.mu.Unlock()
			if restart > 0 && now.Sub(time.Unix(0, c.lastRx.Load())) > restart {
				c.fail(errors.New("openvpn: server stopped answering"))
				return
			}
		}
	}
}

// pingLoop keeps the session alive when nothing else is sent.
func (c *Conn) pingLoop() {
	every := c.pushed.Ping
	if every <= 0 {
		every = 10 * time.Second
	}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-t.C:
			if now.Sub(time.Unix(0, c.lastTx.Load())) >= every {
				_ = c.writeData(pingMagic, false)
			}
		}
	}
}

// WritePacket sends one IP packet through the tunnel.
func (c *Conn) WritePacket(pkt []byte) error {
	return c.writeData(pkt, true)
}

func (c *Conn) writeData(plain []byte, count bool) error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		return err
	}
	k := c.cur
	if k == nil || !k.ready {
		c.mu.Unlock()
		return errors.New("openvpn: not connected")
	}
	k.outPID++
	pid := k.outPID
	peer := c.pushed.PeerID
	c.mu.Unlock()
	var head []byte
	if peer >= 0 {
		head = []byte{opDataV2<<3 | k.id, 0, 0, 0}
		head[1], head[2], head[3] = byte(peer>>16), byte(peer>>8), byte(peer)
	} else {
		head = []byte{opDataV1<<3 | k.id}
	}
	if count {
		c.txBytes.Add(uint64(len(plain)))
	}
	c.lastTx.Store(time.Now().UnixNano())
	return c.tr.send(k.out.seal(head, pid, plain))
}

// ReadPacket returns the next IP packet from the tunnel.
func (c *Conn) ReadPacket() ([]byte, error) {
	select {
	case p := <-c.in:
		return p, nil
	case <-c.done:
		c.mu.Lock()
		defer c.mu.Unlock()
		return nil, c.err
	}
}

// Pushed returns the server's settings.
func (c *Conn) Pushed() Pushed { return c.pushed }

// Stats returns payload byte counters and when the server was last heard.
func (c *Conn) Stats() (rx, tx uint64, last time.Time) {
	return c.rxBytes.Load(), c.txBytes.Load(), time.Unix(0, c.lastRx.Load())
}

// Done is closed when the connection fails or is closed.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Err returns why the connection ended.
func (c *Conn) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func (c *Conn) fail(err error) {
	if err == nil {
		err = ErrClosed
	}
	c.mu.Lock()
	if c.err == nil {
		c.err = err
		for _, k := range c.keys {
			k.closed = true
		}
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	c.once.Do(func() {
		close(c.done)
		c.tr.close()
	})
}

// Close ends the session, telling the server over UDP so it can free the
// slot at once.
func (c *Conn) Close() error {
	if c.Err() == nil && !c.cfg.TCP {
		// OCC exit message: magic, then opcode 6.
		_ = c.writeData(occExit, false)
	}
	c.fail(ErrClosed)
	return nil
}

var occExit = append([]byte{0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81, 0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c}, 6)
