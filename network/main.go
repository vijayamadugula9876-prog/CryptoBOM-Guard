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
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
)

func main() {
	certificateTarget := flag.String("certificate", "", "TLS server host:port to inspect (certificate probe mode)")
	service := flag.String("service", "example-test-site", "service name from ../contract/services.json")
	certOutput := flag.String("certificate-output", "../out/network.json", "certificate findings JSON output path")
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
		if err := probeCertificate(*certificateTarget, *service, *certOutput, *tlsTimeout); err != nil {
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

func probeCertificate(target, service, output string, timeout time.Duration) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", target, &tls.Config{MinVersion: tls.VersionTLS10})
	if err != nil {
		return fmt.Errorf("TLS connection to %s: %w", target, err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("server %s supplied no certificate", target)
	}
	cert := state.PeerCertificates[0]
	keyAlgorithm, keySize := publicKeyInfo(cert.PublicKey)
	if keyAlgorithm == "" {
		return fmt.Errorf("unsupported certificate public key type %T", cert.PublicKey)
	}
	findings := []finding{
		{service, keyAlgorithm, &keySize, "certificate", "tls", target, "high"},
		{service, signatureAlgorithmName(cert.SignatureAlgorithm), nil, "certificate", "tls", target, "high"},
	}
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
	log.Printf("TLS %s: %s %d-bit key, signature %s; wrote %s", target, keyAlgorithm, keySize, cert.SignatureAlgorithm, output)
	return nil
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

func signatureAlgorithmName(a x509.SignatureAlgorithm) string { return a.String() }
