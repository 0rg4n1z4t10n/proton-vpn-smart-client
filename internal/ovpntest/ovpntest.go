// Package ovpntest runs a real OpenVPN server for tests. It needs the
// openvpn binary, root and /dev/net/tun; tests call Available first.
package ovpntest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Available reports why the server can't run here, or "" when it can.
func Available() string {
	if os.Getenv("OPENVPN_INTEROP") != "1" {
		return "set OPENVPN_INTEROP=1 to run against a real openvpn server (needs root)"
	}
	if _, err := exec.LookPath("openvpn"); err != nil {
		return "openvpn is not installed"
	}
	return ""
}

// Server is a running OpenVPN server.
type Server struct {
	Addr     netip.AddrPort
	Gateway  netip.Addr // the server's address inside the tunnel
	Domain   string     // the server certificate's name
	CA       *x509.CertPool
	TLSCrypt [256]byte
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
}

// Options picks the server's transport and subnet.
type Options struct {
	TCP    bool
	Port   int
	Subnet int // second octet of 10.N.0.0/16
	Dev    string
	Extra  []string
}

// Start runs an OpenVPN server until the test ends.
func Start(t *testing.T, o Options) *Server {
	t.Helper()
	dir := t.TempDir()
	s := &Server{Domain: "node-test-1.example", Addr: netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", o.Port)),
		Gateway: netip.MustParseAddr(fmt.Sprintf("10.%d.0.1", o.Subnet))}
	write := func(name, typ string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var err error
	s.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &s.caKey.PublicKey, s.caKey)
	if err != nil {
		t.Fatal(err)
	}
	s.caCert, _ = x509.ParseCertificate(caDER)
	s.CA = x509.NewCertPool()
	s.CA.AddCert(s.caCert)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: s.Domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, s.caCert, &srvKey.PublicKey, s.caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvKeyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	rand.Read(s.TLSCrypt[:])
	tcPath := filepath.Join(dir, "tc.key")
	os.WriteFile(tcPath, []byte(StaticKeyText(s.TLSCrypt)), 0o600)

	proto := "udp4"
	if o.TCP {
		proto = "tcp4-server"
	}
	dev := o.Dev
	if dev == "" {
		dev = fmt.Sprintf("tunovt%d", o.Subnet)
	}
	args := []string{"--mode", "server", "--tls-server", "--dev", dev, "--dev-type", "tun", "--proto", proto,
		"--port", fmt.Sprint(o.Port), "--local", "127.0.0.1",
		"--ca", write("ca.pem", "CERTIFICATE", caDER), "--cert", write("srv.pem", "CERTIFICATE", srvDER), "--key", write("srv.key", "PRIVATE KEY", srvKeyDER),
		"--dh", "none", "--tls-crypt", tcPath, "--topology", "subnet", "--server", fmt.Sprintf("10.%d.0.0", o.Subnet), "255.255.0.0",
		"--keepalive", "10", "60", "--push", "dhcp-option DNS " + s.Gateway.String(), "--data-ciphers", "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305", "--verb", "3"}
	args = append(args, o.Extra...)
	var logs bytes.Buffer
	cmd := exec.Command("openvpn", args...)
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("openvpn server log:\n%s", logs.String())
		}
	})
	// Wait for the tunnel interface to carry the gateway address.
	for i := 0; i < 100; i++ {
		if hasAddr(s.Gateway) {
			return s
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("openvpn server didn't come up:\n%s", logs.String())
	return nil
}

func hasAddr(a netip.Addr) bool {
	addrs, _ := net.InterfaceAddrs()
	for _, x := range addrs {
		if p, err := netip.ParsePrefix(x.String()); err == nil && p.Addr() == a {
			return true
		}
	}
	return false
}

// IssueCert signs an Ed25519 public key (PKIX PEM) as a client
// certificate, the way Proton's certificate endpoint does.
func (s *Server) IssueCert(pubPEM string) (string, error) {
	blk, _ := pem.Decode([]byte(pubPEM))
	if blk == nil {
		return "", errors.New("public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, s.caCert, pub, s.caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// StaticKeyText renders a static key in OpenVPN's file format.
func StaticKeyText(k [256]byte) string {
	var sb strings.Builder
	sb.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	for i := 0; i < len(k); i += 16 {
		fmt.Fprintf(&sb, "%x\n", k[i:i+16])
	}
	sb.WriteString("-----END OpenVPN Static key V1-----\n")
	return sb.String()
}
