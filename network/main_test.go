package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSignatureAlgorithmName(t *testing.T) {
	tests := []struct {
		alg  x509.SignatureAlgorithm
		want string
	}{
		{x509.SHA1WithRSA, "SHA-1"},
		{x509.MD5WithRSA, "MD5"},
		{x509.SHA256WithRSA, "SHA-256"},
		{x509.SHA384WithRSA, "SHA-384"},
		{x509.SHA512WithRSA, "SHA-512"},
		{x509.ECDSAWithSHA1, "SHA-1"},
		{x509.ECDSAWithSHA256, "SHA-256"},
		{x509.ECDSAWithSHA384, "SHA-384"},
		{x509.ECDSAWithSHA512, "SHA-512"},
		{x509.SHA256WithRSAPSS, "SHA-256"},
		{x509.PureEd25519, "Ed25519"},
	}

	for _, tc := range tests {
		if got := signatureAlgorithmName(tc.alg); got != tc.want {
			t.Errorf("signatureAlgorithmName(%v) = %q, want %q", tc.alg, got, tc.want)
		}
	}
}

func TestCipherAlgorithmInfo(t *testing.T) {
	tests := []struct {
		id      uint16
		wantAlg string
		wantBit int
		hasBit  bool
	}{
		{tls.TLS_AES_128_GCM_SHA256, "AES", 128, true},
		{tls.TLS_AES_256_GCM_SHA384, "AES", 256, true},
		{tls.TLS_CHACHA20_POLY1305_SHA256, "CHACHA20", 256, true},
		{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, "3DES", 168, true},
	}

	for _, tc := range tests {
		alg, bits := cipherAlgorithmInfo(tc.id)
		if alg != tc.wantAlg {
			t.Errorf("cipherAlgorithmInfo(%#x) alg = %q, want %q", tc.id, alg, tc.wantAlg)
		}
		if tc.hasBit && (bits == nil || *bits != tc.wantBit) {
			t.Errorf("cipherAlgorithmInfo(%#x) bits = %v, want %d", tc.id, bits, tc.wantBit)
		}
	}
}

func TestKeyExchangeInfo(t *testing.T) {
	tests := []struct {
		curve   tls.CurveID
		wantAlg string
		wantBit *int
	}{
		{tls.X25519MLKEM768, "ML-KEM", nil},
		{curveSecP256r1MLKEM768, "ML-KEM", nil},
		{curveSecP384r1MLKEM1024, "ML-KEM", nil},
		{curveMLKEM1024, "ML-KEM", nil},
		{tls.X25519, "ECDH", intPtr(255)},
		{tls.CurveP256, "ECDH", intPtr(256)},
		{tls.CurveP384, "ECDH", intPtr(384)},
		{tls.CurveP521, "ECDH", intPtr(521)},
		{0, "RSA", nil},
	}

	for _, tc := range tests {
		alg, bits := keyExchangeInfo(tc.curve)
		if alg != tc.wantAlg {
			t.Errorf("keyExchangeInfo(%v) alg = %q, want %q", tc.curve, alg, tc.wantAlg)
		}
		if (bits == nil) != (tc.wantBit == nil) || (bits != nil && *bits != *tc.wantBit) {
			t.Errorf("keyExchangeInfo(%v) bits = %v, want %v", tc.curve, bits, tc.wantBit)
		}
	}
}

func TestWriteFindingsSeparateFiles(t *testing.T) {
	dir := t.TempDir()
	netPath := filepath.Join(dir, "network.json")
	certPath := filepath.Join(dir, "certificate.json")

	netFindings := buildNetworkFindings(tls.ConnectionState{
		CipherSuite: tls.TLS_AES_128_GCM_SHA256,
		CurveID:     tls.X25519MLKEM768,
	}, "example-test-site", "example-test-site:443")

	bits := 2048
	certFindings := []finding{
		{"example-test-site", "RSA", &bits, "certificate", "tls", "example-test-site:443", "high"},
		{"example-test-site", signatureAlgorithmName(x509.SHA256WithRSA), nil, "certificate", "tls", "example-test-site:443", "high"},
	}

	if err := writeFindings(netPath, netFindings); err != nil {
		t.Fatalf("write network findings: %v", err)
	}
	if err := writeFindings(certPath, certFindings); err != nil {
		t.Fatalf("write certificate findings: %v", err)
	}

	var gotNet, gotCert []finding
	nb, err := os.ReadFile(netPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(nb, &gotNet); err != nil {
		t.Fatal(err)
	}
	cb, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cb, &gotCert); err != nil {
		t.Fatal(err)
	}

	if len(gotNet) != 2 || gotNet[0].Algorithm != "AES" || gotNet[1].Algorithm != "ML-KEM" {
		t.Fatalf("unexpected network findings: %+v", gotNet)
	}
	if len(gotCert) != 2 || gotCert[0].Algorithm != "RSA" || gotCert[1].Algorithm != "SHA-256" {
		t.Fatalf("unexpected certificate findings: %+v", gotCert)
	}
}

func TestProbeTLSWithCAFileRSA1024(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate RSA 1024 key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create self-signed certificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	dir := t.TempDir()
	caPath := filepath.Join(dir, "test-ca.crt")
	if err := os.WriteFile(caPath, certPEM, 0644); err != nil {
		t.Fatalf("write CA file: %v", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{tlsCert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err != nil {
		t.Fatalf("listen TLS: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()

	netOut := filepath.Join(dir, "network.json")
	certOut := filepath.Join(dir, "certificate.json")

	// Without -ca-file, certificate verification must fail.
	if err := probeTLS(ln.Addr().String(), "example-test-site", netOut, certOut, "", 5*time.Second); err == nil {
		t.Fatal("expected probeTLS without -ca-file to fail certificate verification")
	}

	// With -ca-file, verification succeeds and captures RSA 1024 + ML-KEM.
	if err := probeTLS(ln.Addr().String(), "example-test-site", netOut, certOut, caPath, 5*time.Second); err != nil {
		t.Fatalf("probeTLS with -ca-file failed: %v", err)
	}

	var gotCert, gotNet []finding
	cb, err := os.ReadFile(certOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(cb, &gotCert); err != nil {
		t.Fatal(err)
	}
	nb, err := os.ReadFile(netOut)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(nb, &gotNet); err != nil {
		t.Fatal(err)
	}

	if len(gotCert) != 2 || gotCert[0].Algorithm != "RSA" || gotCert[0].KeySize == nil || *gotCert[0].KeySize != 1024 {
		t.Fatalf("expected RSA 1024 in certificate findings, got %+v", gotCert)
	}
	if len(gotNet) != 2 || gotNet[1].Algorithm != "ML-KEM" {
		t.Fatalf("expected ML-KEM in network findings, got %+v", gotNet)
	}
}

func TestBuildTLSConfigInvalidCAFile(t *testing.T) {
	dir := t.TempDir()
	badPath := filepath.Join(dir, "not-a-cert.pem")
	if err := os.WriteFile(badPath, []byte("not pem data"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := buildTLSConfig(badPath); err == nil {
		t.Fatal("expected error for invalid PEM CA file")
	}
	if _, err := buildTLSConfig(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("expected error for missing CA file")
	}
}
