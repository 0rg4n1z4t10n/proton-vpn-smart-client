package proton

import (
	"strings"
	"testing"

	"golang.org/x/crypto/curve25519"
)

func TestX25519ConversionMatches(t *testing.T) {
	for i := 0; i < 20; i++ {
		k, err := NewKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		priv := k.X25519PrivateKey()
		fromPriv, err := curve25519.X25519(priv[:], curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		fromPub, err := k.X25519PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		if string(fromPriv) != string(fromPub[:]) {
			t.Fatalf("public keys differ")
		}
		k2, err := KeyPairFromSeed(k.SeedBase64())
		if err != nil || string(k2.Ed25519) != string(k.Ed25519) {
			t.Fatalf("seed round trip failed")
		}
		if !strings.HasPrefix(k.PublicKeyPEM(), "-----BEGIN PUBLIC KEY-----") {
			t.Fatal("bad pem")
		}
	}
}

func TestEntryFor(t *testing.T) {
	p := PhysicalServer{EntryIP: "", EntryPerProtocol: map[string]*ProtocolEntry{
		"WireGuardUDP": {IPv4: "1.1.1.1", Ports: []int{1234}},
		"WireGuardTLS": {IPv4: "1.1.1.3"},
		"IKEv2":        nil,
	}}
	if ip, ports, ok := p.EntryFor("WireGuardUDP"); !ok || ip != "1.1.1.1" || len(ports) != 1 {
		t.Fatal("udp")
	}
	if _, _, ok := p.EntryFor("WireGuardTCP"); ok {
		t.Fatal("tcp should be unsupported with null EntryIP")
	}
	if _, _, ok := p.EntryFor("IKEv2"); ok {
		t.Fatal("ikev2 null")
	}
	q := PhysicalServer{EntryIP: "2.2.2.2"}
	if ip, _, ok := q.EntryFor("WireGuardTCP"); !ok || ip != "2.2.2.2" {
		t.Fatal("plain")
	}
}
