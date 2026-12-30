// Package testutil provides helpers shared by tests (self-signed TLS
// certificates with loopback SANs, free TCP ports).
package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// CertResult describes a generated certificate pair.
type CertResult struct {
	CertFile string
	KeyFile  string
	CertPEM  []byte
	KeyPEM   []byte
	Cert     *x509.Certificate
}

// WriteSelfSignedCert writes a self-signed ECDSA P-256 certificate and key
// valid for localhost / 127.0.0.1 / ::1 into dir. It returns the file paths.
func WriteSelfSignedCert(dir string) (*CertResult, error) {
	return WriteSelfSignedCertFor(dir, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
}

// WriteSelfSignedCertFor writes a self-signed certificate with the given DNS
// names and IP SANs.
func WriteSelfSignedCertFor(dir string, dnsNames []string, ips []net.IP) (*CertResult, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "yeebox-test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	// Two certificates can be generated during the same system clock tick.
	certFile := filepath.Join(dir, fmt.Sprintf("cert-%x.pem", serial))
	keyFile := filepath.Join(dir, fmt.Sprintf("key-%x.pem", serial))
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return &CertResult{CertFile: certFile, KeyFile: keyFile, CertPEM: certPEM, KeyPEM: keyPEM, Cert: cert}, nil
}

// FreePort asks the OS for an unused IPv4 loopback port.
func FreePort() (int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// LoopbackPrefix returns 127.0.0.0/8 as an IPv4 prefix.
func LoopbackPrefix() netip.Prefix {
	return netip.MustParsePrefix("127.0.0.0/8")
}
