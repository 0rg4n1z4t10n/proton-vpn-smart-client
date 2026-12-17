package openvpn

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// dataCipher is one direction of the data channel: an AEAD cipher and the
// implicit part of its nonce.
type dataCipher struct {
	aead     cipher.AEAD
	implicit [8]byte
}

func newDataCipher(name string, k []byte) (*dataCipher, error) {
	// k is one OpenVPN "struct key": 64 bytes of cipher key, then 64 of
	// HMAC key. AEAD modes take the implicit IV from the HMAC half.
	var a cipher.AEAD
	var err error
	switch strings.ToUpper(name) {
	case "AES-256-GCM":
		a, err = gcm(k[:32])
	case "AES-128-GCM":
		a, err = gcm(k[:16])
	case "CHACHA20-POLY1305":
		a, err = chacha20poly1305.New(k[:32])
	default:
		return nil, fmt.Errorf("openvpn: unsupported data cipher %q", name)
	}
	if err != nil {
		return nil, err
	}
	d := &dataCipher{aead: a}
	copy(d.implicit[:], k[64:72])
	return d, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (d *dataCipher) nonce(pid uint32) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n, pid)
	copy(n[4:], d.implicit[:])
	return n
}

// seal builds a data packet. head is the opcode byte, or the opcode and
// peer id for P_DATA_V2; both are authenticated along with the packet id.
// The wire layout is head, packet id, tag, ciphertext.
func (d *dataCipher) seal(head []byte, pid uint32, plain []byte) []byte {
	out := make([]byte, 0, len(head)+4+16+len(plain))
	out = append(out, head...)
	out = binary.BigEndian.AppendUint32(out, pid)
	aad := out[len(head):]
	if len(head) == 4 {
		aad = out
	}
	sealed := d.aead.Seal(nil, d.nonce(pid), plain, aad)
	ct, tag := sealed[:len(plain)], sealed[len(plain):]
	out = append(out, tag...)
	return append(out, ct...)
}

var errDataAuth = errors.New("openvpn: data packet failed authentication")

// open reverses seal; headLen is 1 for P_DATA_V1 and 4 for P_DATA_V2.
func (d *dataCipher) open(pkt []byte, headLen int) (uint32, []byte, error) {
	if len(pkt) < headLen+4+16 {
		return 0, nil, errDataAuth
	}
	pid := binary.BigEndian.Uint32(pkt[headLen:])
	aad := pkt[headLen : headLen+4]
	if headLen == 4 {
		aad = pkt[:headLen+4]
	}
	tag := pkt[headLen+4 : headLen+20]
	ct := pkt[headLen+20:]
	buf := make([]byte, 0, len(ct)+16)
	buf = append(buf, ct...)
	buf = append(buf, tag...)
	plain, err := d.aead.Open(buf[:0], d.nonce(pid), buf, aad)
	if err != nil {
		return 0, nil, errDataAuth
	}
	return pid, plain, nil
}

// replayWindow rejects packet ids seen before or too far behind.
type replayWindow struct {
	top  uint32
	bits uint64
}

func (w *replayWindow) accept(pid uint32) bool {
	if pid == 0 {
		return false
	}
	switch {
	case pid > w.top:
		shift := pid - w.top
		if shift >= 64 {
			w.bits = 0
		} else {
			w.bits <<= shift
		}
		w.bits |= 1
		w.top = pid
		return true
	case w.top-pid >= 64:
		return false
	default:
		bit := uint64(1) << (w.top - pid)
		if w.bits&bit != 0 {
			return false
		}
		w.bits |= bit
		return true
	}
}

// pingMagic is the payload of an OpenVPN keepalive ping.
var pingMagic = []byte{0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48}
