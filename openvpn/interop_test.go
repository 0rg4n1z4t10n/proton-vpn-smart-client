package openvpn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestInterop connects to a real OpenVPN server and pings through it. It
// needs the openvpn binary, root and /dev/net/tun, so it runs only when
// OPENVPN_INTEROP=1.
func TestInterop(t *testing.T) {
	if os.Getenv("OPENVPN_INTEROP") != "1" {
		t.Skip("set OPENVPN_INTEROP=1 to run against a real openvpn server (needs root)")
	}
	bin, err := exec.LookPath("openvpn")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		tcp   bool
		noEKM bool
		extra []string
	}{
		{"udp", false, false, nil},
		{"tcp", true, false, nil},
		{"udp-prf", false, true, nil},
		{"udp-renegotiate", false, false, []string{"--reneg-sec", "6"}},
		{"udp-chacha", false, false, []string{"--data-ciphers", "CHACHA20-POLY1305"}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := 21194 + i
			subnet := fmt.Sprintf("10.%d.0.0", 96+i)
			gw := netip.MustParseAddr(fmt.Sprintf("10.%d.0.1", 96+i))
			pki := newPKI(t)
			args := []string{"--mode", "server", "--tls-server", "--dev", fmt.Sprintf("tunovpn%d", i), "--dev-type", "tun",
				"--proto", map[bool]string{false: "udp4", true: "tcp4-server"}[tc.tcp], "--port", fmt.Sprint(port), "--local", "127.0.0.1",
				"--ca", pki.ca, "--cert", pki.cert, "--key", pki.key, "--dh", "none", "--tls-crypt", pki.tc,
				"--topology", "subnet", "--server", subnet, "255.255.0.0", "--keepalive", "10", "60",
				"--push", "dhcp-option DNS " + gw.String(), "--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
				"--verb", "4"}
			args = append(args, tc.extra...)
			var logs bytes.Buffer
			cmd := exec.Command(bin, args...)
			cmd.Stdout, cmd.Stderr = &logs, &logs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cmd.Process.Kill()
				cmd.Wait()
				if t.Failed() {
					t.Logf("server log:\n%s", logs.String())
				}
			}()
			time.Sleep(time.Second)

			key := pki.static
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := Dial(ctx, Config{Remote: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port)), TCP: tc.tcp, CA: pki.pool,
				Certificate: pki.client, TLSCrypt: &key, Platform: "linux", noEKM: tc.noEKM, Logf: t.Logf})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			p := c.Pushed()
			if p.EKM == tc.noEKM {
				t.Errorf("EKM = %v, want %v", p.EKM, !tc.noEKM)
			}
			if len(p.DNS) != 1 || p.DNS[0] != gw {
				t.Errorf("DNS = %v", p.DNS)
			}
			ping(t, c, p.IPv4.Addr(), gw, 1)
			if tc.extra != nil && tc.extra[0] == "--reneg-sec" {
				// Keep pinging across two renegotiations.
				deadline := time.Now().Add(15 * time.Second)
				seq := uint16(2)
				for time.Now().Before(deadline) {
					ping(t, c, p.IPv4.Addr(), gw, seq)
					seq++
					time.Sleep(500 * time.Millisecond)
				}
				c.mu.Lock()
				id := c.cur.id
				c.mu.Unlock()
				if id == 0 {
					t.Error("no renegotiation happened")
				}
			}
		})
	}
}

func ping(t *testing.T, c *Conn, src, dst netip.Addr, seq uint16) {
	t.Helper()
	payload := []byte("smartvpn")
	icmp := make([]byte, 8+len(payload))
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:], 0x5356)
	binary.BigEndian.PutUint16(icmp[6:], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:], checksum(icmp))
	ip := make([]byte, 20+len(icmp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 1
	s, d := src.As4(), dst.As4()
	copy(ip[12:], s[:])
	copy(ip[16:], d[:])
	binary.BigEndian.PutUint16(ip[10:], checksum(ip[:20]))
	copy(ip[20:], icmp)
	got := make(chan []byte, 1)
	go func() {
		for {
			p, err := c.ReadPacket()
			if err != nil {
				return
			}
			if len(p) >= 28 && p[9] == 1 && p[20] == 0 && binary.BigEndian.Uint16(p[26:]) == seq {
				got <- p
				return
			}
		}
	}()
	for try := 0; try < 3; try++ {
		if err := c.WritePacket(ip); err != nil {
			t.Fatal(err)
		}
		select {
		case <-got:
			return
		case <-time.After(2 * time.Second):
		}
	}
	t.Fatalf("no echo reply for seq %d", seq)
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

type testPKI struct {
	ca, cert, key, tc string
	pool              *x509.CertPool
	client            tls.Certificate
	static            StaticKey
}

func newPKI(t *testing.T) testPKI {
	dir := t.TempDir()
	write := func(name string, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	// Proton issues Ed25519 client certificates.
	cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
	cliDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, caCert, cpub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var static StaticKey
	rand.Read(static[:])
	var sb strings.Builder
	sb.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < len(static); i += 16 {
		fmt.Fprintf(&sb, "%x\n", static[i:i+16])
	}
	sb.WriteString("-----END OpenVPN Static key V1-----\n")
	tcPath := filepath.Join(dir, "tc.key")
	os.WriteFile(tcPath, []byte(sb.String()), 0o600)
	parsed, err := ParseStaticKey(sb.String())
	if err != nil || parsed != static {
		t.Fatal("static key round trip", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return testPKI{
		ca: write("ca.pem", "CERTIFICATE", caDER), cert: write("srv.pem", "CERTIFICATE", srvDER), key: write("srv.key", "PRIVATE KEY", srvKeyDER), tc: tcPath,
		pool: pool, client: tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cpriv}, static: static,
	}
}
