package openvpn

import (
	"crypto/x509"
	_ "embed"
	"fmt"
)

// Proton's OpenVPN servers are signed by the ProtonVPN Root CA and wrap
// their control channel with one fixed tls-crypt key. Both are public key
// material that every Proton OpenVPN client configuration carries; they
// are kept here as data files so a change on Proton's side means swapping
// a file.
var (
	//go:embed protondata/ca.pem
	protonCAPEM []byte
	//go:embed protondata/tls-crypt.key
	protonTLSCryptText string
)

// ProtonCA returns a pool holding the ProtonVPN Root CA.
func ProtonCA() *x509.CertPool {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(protonCAPEM) {
		panic("openvpn: bad embedded Proton CA")
	}
	return p
}

// ProtonTLSCrypt returns Proton's tls-crypt key.
func ProtonTLSCrypt() StaticKey {
	k, err := ParseStaticKey(protonTLSCryptText)
	if err != nil {
		panic(fmt.Sprintf("openvpn: bad embedded tls-crypt key: %v", err))
	}
	return k
}
