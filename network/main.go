// tls-capture passively records packets matching a BPF filter to a pcap file.
// It does not initiate a connection or alter the target.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	certificateTarget := flag.String("certificate", "", "TLS server host:port to inspect (writes network and certificate findings)")
	service := flag.String("service", "example-test-site", "service name from ../contract/services.json")
	certOutput := flag.String("certificate-output", "../out/certificate.json", "certificate findings JSON output path")
	netOutput := flag.String("network-output", "../out/network.json", "network findings JSON output path")
	caFile := flag.String("ca-file", "", "optional PEM CA certificate file to trust (certificate verification stays enabled)")
	tlsTimeout := flag.Duration("timeout", 10*time.Second, "TLS connection timeout")
	device := flag.String("interface", "", "capture interface name (required; list interfaces with -list)")
	filter := flag.String("filter", "tcp port 443", "libpcap/BPF filter")
	duration := flag.Duration("duration", 15*time.Second, "capture duration, for example 20s")
	output := flag.String("output", "../out/tls-handshake.pcap", "pcap output path")
	list := flag.Bool("list", false, "list capture interfaces and exit")
	flag.Parse()

	if *certificateTarget != "" {
		if *tlsTimeout <= 0 {
			log.Fatal("-timeout must be positive")
		}
		if err := probeTLS(*certificateTarget, *service, *netOutput, *certOutput, *caFile, *tlsTimeout); err != nil {
			log.Fatal(err)
		}
		return
	}

	devices, err := pcap.FindAllDevs()
	if err != nil {
		log.Fatalf("list capture interfaces: %v", err)
	}
	if *list {
		for _, d := range devices {
			fmt.Printf("%s\t%s\n", d.Name, d.Description)
		}
		return
	}
	if *device == "" {
		log.Fatal("-interface is required; run with -list to see available interfaces")
	}
	if *duration <= 0 {
		log.Fatal("-duration must be positive")
	}

	handle, err := pcap.OpenLive(*device, 65535, true, 250*time.Millisecond)
	if err != nil {
		log.Fatalf("open interface %q (packet capture permissions/Npcap may be required): %v", *device, err)
	}
	defer handle.Close()
	if err := handle.SetBPFFilter(*filter); err != nil {
		log.Fatalf("apply BPF filter %q: %v", *filter, err)
	}

	if err := os.MkdirAll(filepath.Dir(*output), 0755); err != nil {
		log.Fatalf("create output directory: %v", err)
	}
	file, err := os.Create(*output)
	if err != nil {
		log.Fatalf("create pcap %q: %v", *output, err)
	}
	defer file.Close()

	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, handle.LinkType()); err != nil {
		log.Fatalf("write pcap header: %v", err)
	}

	log.Printf("capturing on %s with filter %q for %s; writing %s", *device, *filter, *duration, *output)
	deadline := time.Now().Add(*duration)
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	packetSource.DecodeOptions = gopacket.DecodeOptions{Lazy: true, NoCopy: true}
	var saved int
	for time.Now().Before(deadline) {
		packet, readErr := packetSource.NextPacket()
		if readErr != nil {
			if readErr == pcap.NextErrorTimeoutExpired {
				continue
			}
			log.Fatalf("read packet: %v", readErr)
		}
		ci := packet.Metadata().CaptureInfo
		data := packet.Data()
		if err := writer.WritePacket(ci, data); err != nil {
			log.Fatalf("write packet: %v", err)
		}
		saved++
	}
	if err := file.Sync(); err != nil {
		log.Fatalf("sync pcap: %v", err)
	}
	if saved == 0 {
		log.Printf("no packets matched the filter; check the interface, filter, and capture permissions")
		return
	}
	log.Printf("saved %d packets to %s", saved, *output)
}

type finding struct {
	Service    string `json:"service"`
	Algorithm  string `json:"algorithm"`
	KeySize    *int   `json:"key_size"`
	Usage      string `json:"usage"`
	Source     string `json:"source"`
	Location   string `json:"location"`
	Confidence string `json:"confidence"`
}

func buildTLSConfig(caFile string) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS10,
	}
	if caFile == "" {
		return cfg, nil
	}
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file %q: %w", caFile, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("no valid PEM certificates found in CA file %q", caFile)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

func probeTLS(target, service, netOutput, certOutput, caFile string, timeout time.Duration) error {
	tlsConfig, err := buildTLSConfig(caFile)
	if err != nil {
		return err
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", target, tlsConfig)
	if err != nil {
		return fmt.Errorf("TLS connection to %s: %w", target, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("server %s supplied no certificate", target)
	}

	netFindings := buildNetworkFindings(state, service, target)
	certFindings, keyAlgorithm, keySize, sigAlgorithm, err := buildCertificateFindings(state.PeerCertificates[0], service, target)
	if err != nil {
		return err
	}

	if err := writeFindings(netOutput, netFindings); err != nil {
		return err
	}
	if err := writeFindings(certOutput, certFindings); err != nil {
		return err
	}

	cipherName := tls.CipherSuiteName(state.CipherSuite)
	log.Printf("TLS %s: cipher %s, key exchange %s; wrote %s", target, cipherName, keyExchangeLabel(state.CurveID), netOutput)
	log.Printf("TLS %s: %s %d-bit key, signature %s (%s); wrote %s", target, keyAlgorithm, keySize, state.PeerCertificates[0].SignatureAlgorithm, sigAlgorithm, certOutput)
	return nil
}

func buildNetworkFindings(state tls.ConnectionState, service, target string) []finding {
	cipherAlg, cipherBits := cipherAlgorithmInfo(state.CipherSuite)
	kexAlg, kexBits := keyExchangeInfo(state.CurveID)
	return []finding{
		{service, cipherAlg, cipherBits, "encryption", "tls", target, "high"},
		{service, kexAlg, kexBits, "key_exchange", "tls", target, "high"},
	}
}

func buildCertificateFindings(cert *x509.Certificate, service, target string) ([]finding, string, int, string, error) {
	keyAlgorithm, keySize := publicKeyInfo(cert.PublicKey)
	if keyAlgorithm == "" {
		return nil, "", 0, "", fmt.Errorf("unsupported certificate public key type %T", cert.PublicKey)
	}
	sigAlgorithm := signatureAlgorithmName(cert.SignatureAlgorithm)
	findings := []finding{
		{service, keyAlgorithm, &keySize, "certificate", "tls", target, "high"},
		{service, sigAlgorithm, nil, "certificate", "tls", target, "high"},
	}
	return findings, keyAlgorithm, keySize, sigAlgorithm, nil
}

func writeFindings(output string, findings []finding) error {
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	b, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(output, append(b, '\n'), 0644); err != nil {
		return fmt.Errorf("write findings %q: %w", output, err)
	}
	return nil
}

func intPtr(v int) *int { return &v }

func cipherAlgorithmInfo(id uint16) (string, *int) {
	name := tls.CipherSuiteName(id)
	switch {
	case strings.Contains(name, "AES_128_"):
		return "AES", intPtr(128)
	case strings.Contains(name, "AES_256_"):
		return "AES", intPtr(256)
	case strings.Contains(name, "CHACHA20_"):
		return "CHACHA20", intPtr(256)
	case strings.Contains(name, "3DES_"):
		return "3DES", intPtr(168)
	case strings.Contains(name, "RC4_128_"):
		return "RC4", intPtr(128)
	case strings.Contains(name, "RC4_"):
		return "RC4", nil
	case strings.Contains(name, "DES_"):
		return "DES", intPtr(56)
	default:
		return name, nil
	}
}

const (
	curveSecP256r1MLKEM768  tls.CurveID = 4587
	curveSecP384r1MLKEM1024 tls.CurveID = 4589
	curveMLKEM1024          tls.CurveID = 514
)

func keyExchangeInfo(curve tls.CurveID) (string, *int) {
	switch curve {
	case 0:
		return "RSA", nil
	case tls.X25519MLKEM768, curveSecP256r1MLKEM768, curveSecP384r1MLKEM1024, curveMLKEM1024:
		return "ML-KEM", nil
	case tls.X25519:
		return "ECDH", intPtr(255)
	case tls.CurveP256:
		return "ECDH", intPtr(256)
	case tls.CurveP384:
		return "ECDH", intPtr(384)
	case tls.CurveP521:
		return "ECDH", intPtr(521)
	default:
		name := curve.String()
		if strings.Contains(strings.ToUpper(name), "MLKEM") {
			return "ML-KEM", nil
		}
		return name, nil
	}
}

func keyExchangeLabel(curve tls.CurveID) string {
	if curve == 0 {
		return "RSA"
	}
	return curve.String()
}

func publicKeyInfo(key any) (string, int) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", len(k) * 8
	default:
		return "", 0
	}
}

func signatureAlgorithmName(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.MD2WithRSA:
		return "MD2"
	case x509.MD5WithRSA:
		return "MD5"
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return "SHA-1"
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.DSAWithSHA256, x509.ECDSAWithSHA256:
		return "SHA-256"
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		return "SHA-384"
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		return "SHA-512"
	case x509.PureEd25519:
		return "Ed25519"
	default:
		return a.String()
	}
}
