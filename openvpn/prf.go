package openvpn

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"hash"
)

// pHash is P_hash from TLS 1.0 (RFC 2246 section 5).
func pHash(h func() hash.Hash, secret, seed []byte, out []byte) {
	m := hmac.New(h, secret)
	m.Write(seed)
	a := m.Sum(nil)
	for n := 0; n < len(out); {
		m.Reset()
		m.Write(a)
		m.Write(seed)
		b := m.Sum(nil)
		n += copy(out[n:], b)
		m.Reset()
		m.Write(a)
		a = m.Sum(nil)
	}
}

// prf10 is the TLS 1.0 PRF, which OpenVPN uses to derive data channel keys
// when the peers don't use TLS keying material exporters.
func prf10(secret []byte, label string, seed []byte, n int) []byte {
	ls := append([]byte(label), seed...)
	half := (len(secret) + 1) / 2
	s1, s2 := secret[:half], secret[len(secret)-half:]
	a := make([]byte, n)
	b := make([]byte, n)
	pHash(md5.New, s1, ls, a)
	pHash(sha1.New, s2, ls, b)
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}

// keySource is one side's contribution to the data channel keys.
type keySource struct {
	preMaster [48]byte // client only
	random1   [32]byte
	random2   [32]byte
}

// dataKeys expands both sides' key sources into the two data channel key
// pairs (256 bytes: cipher and HMAC keys for each direction).
func dataKeys(client, server *keySource, clientSID, serverSID [8]byte) [256]byte {
	master := prf10(client.preMaster[:], "OpenVPN master secret", append(client.random1[:], server.random1[:]...), 48)
	seed := make([]byte, 0, 32+32+8+8)
	seed = append(seed, client.random2[:]...)
	seed = append(seed, server.random2[:]...)
	seed = append(seed, clientSID[:]...)
	seed = append(seed, serverSID[:]...)
	var out [256]byte
	copy(out[:], prf10(master, "OpenVPN key expansion", seed, 256))
	return out
}
