package openvpn

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// StaticKey is an OpenVPN static key (2048 bits): two key pairs, each a
// 64-byte cipher key followed by a 64-byte HMAC key.
type StaticKey [256]byte

// ParseStaticKey reads the "OpenVPN Static key V1" text format.
func ParseStaticKey(s string) (StaticKey, error) {
	var k StaticKey
	var hexs strings.Builder
	in := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "-----BEGIN OpenVPN Static key"):
			in = true
		case strings.HasPrefix(line, "-----END OpenVPN Static key"):
			in = false
		case in:
			hexs.WriteString(line)
		}
	}
	b, err := hex.DecodeString(hexs.String())
	if err != nil {
		return k, fmt.Errorf("static key: %w", err)
	}
	if len(b) != len(k) {
		return k, fmt.Errorf("static key: %d bytes, want %d", len(b), len(k))
	}
	copy(k[:], b)
	return k, nil
}

// tlsCrypt wraps control packets as --tls-crypt does: each packet is
// authenticated with HMAC-SHA256 and encrypted with AES-256-CTR, using the
// tag as the IV. The client sends with the second key pair and receives
// with the first.
type tlsCrypt struct {
	encOut, encIn cipher.Block
	macOut, macIn []byte
	pid           uint32
}

const (
	tlsCryptTagLen = 32
	// header (opcode, session id), packet id and time
	tlsCryptHdrLen = 1 + 8 + 4 + 4
)

func newTLSCrypt(k StaticKey, server bool) (*tlsCrypt, error) {
	out, in := k[128:256], k[0:128]
	if server {
		out, in = in, out
	}
	eo, err := aes.NewCipher(out[0:32])
	if err != nil {
		return nil, err
	}
	ei, err := aes.NewCipher(in[0:32])
	if err != nil {
		return nil, err
	}
	return &tlsCrypt{encOut: eo, encIn: ei, macOut: append([]byte(nil), out[64:96]...), macIn: append([]byte(nil), in[64:96]...)}, nil
}

// wrap protects a control packet. hdr is the opcode byte and the session
// id; body is everything after them.
func (t *tlsCrypt) wrap(hdr []byte, body []byte) []byte {
	t.pid++
	out := make([]byte, 0, tlsCryptHdrLen+tlsCryptTagLen+len(body))
	out = append(out, hdr...)
	out = binary.BigEndian.AppendUint32(out, t.pid)
	out = binary.BigEndian.AppendUint32(out, uint32(time.Now().Unix()))
	m := hmac.New(sha256.New, t.macOut)
	m.Write(out)
	m.Write(body)
	tag := m.Sum(nil)
	out = append(out, tag...)
	ct := make([]byte, len(body))
	cipher.NewCTR(t.encOut, tag[:16]).XORKeyStream(ct, body)
	return append(out, ct...)
}

var errTLSCryptAuth = errors.New("tls-crypt: packet failed authentication")

// unwrap checks and decrypts a wrapped control packet, returning the
// header (opcode and session id) and the body.
func (t *tlsCrypt) unwrap(pkt []byte) (hdr, body []byte, err error) {
	if len(pkt) < tlsCryptHdrLen+tlsCryptTagLen {
		return nil, nil, errTLSCryptAuth
	}
	head := pkt[:tlsCryptHdrLen]
	tag := pkt[tlsCryptHdrLen : tlsCryptHdrLen+tlsCryptTagLen]
	ct := pkt[tlsCryptHdrLen+tlsCryptTagLen:]
	body = make([]byte, len(ct))
	cipher.NewCTR(t.encIn, tag[:16]).XORKeyStream(body, ct)
	m := hmac.New(sha256.New, t.macIn)
	m.Write(head)
	m.Write(body)
	if !hmac.Equal(m.Sum(nil), tag) {
		return nil, nil, errTLSCryptAuth
	}
	return head[:9], body, nil
}
