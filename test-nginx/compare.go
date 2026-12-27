// compare.go runs the CryptoBOM-Guard network probe against both test nginx
// servers (weak on 8443, hardened on 8444), checks TLS version behavior
// (negotiated version and whether TLS 1.2 is still accepted), prints a
// before/after Markdown table, and writes it to BEFORE_AFTER.md.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type finding struct {
	Service    string `json:"service"`
	Algorithm  string `json:"algorithm"`
	KeySize    *int   `json:"key_size"`
	Usage      string `json:"usage"`
	Source     string `json:"source"`
	Location   string `json:"location"`
	Confidence string `json:"confidence"`
}

type targetResult struct {
	label          string
	addr           string
	certKey        string
	signature      string
	keyExchange    string
	cipher         string
	tlsVersion     string
	tls12Supported string
}

func main() {
	weakAddr := flag.String("weak", "localhost:8443", "weak test server host:port")
	weakCA := flag.String("weak-ca", "certs/cert.pem", "CA file for the weak test server")
	fixedAddr := flag.String("fixed", "localhost:8444", "hardened test server host:port")
	fixedCA := flag.String("fixed-ca", "fixed/certs/cert.pem", "CA file for the hardened test server")
	networkDir := flag.String("network-dir", "../network", "path to CryptoBOM-Guard/network")
	service := flag.String("service", "example-test-site", "service name for the probe")
	output := flag.String("output", "BEFORE_AFTER.md", "markdown output path")
	flag.Parse()

	before, err := inspectTarget("Before (weak)", *weakAddr, *weakCA, *networkDir, *service)
	if err != nil {
		fatalf("weak server check failed: %v", err)
	}
	after, err := inspectTarget("After (hardened)", *fixedAddr, *fixedCA, *networkDir, *service)
	if err != nil {
		fatalf("hardened server check failed: %v", err)
	}

	md := renderMarkdown(before, after)
	fmt.Print(md)

	if err := os.WriteFile(*output, []byte(md), 0644); err != nil {
		fatalf("write %s: %v", *output, err)
	}
	fmt.Fprintf(os.Stderr, "Saved %s\n", *output)
}

func inspectTarget(label, addr, caFile, networkDir, service string) (targetResult, error) {
	absCA, err := filepath.Abs(caFile)
	if err != nil {
		return targetResult{}, err
	}
	tmpDir, err := os.MkdirTemp("", "cryptobom-compare-*")
	if err != nil {
		return targetResult{}, err
	}
	defer os.RemoveAll(tmpDir)

	netOut := filepath.Join(tmpDir, "network.json")
	certOut := filepath.Join(tmpDir, "certificate.json")

	cmd := exec.Command("go", "run", ".",
		"-certificate", addr,
		"-ca-file", absCA,
		"-service", service,
		"-network-output", netOut,
		"-certificate-output", certOut,
	)
	cmd.Dir = networkDir
	probeOutput, err := cmd.CombinedOutput()
	if err != nil {
		return targetResult{}, fmt.Errorf("probe %s failed: %w\n%s", addr, err, string(probeOutput))
	}

	certFindings, err := readFindings(certOut)
	if err != nil {
		return targetResult{}, err
	}
	netFindings, err := readFindings(netOut)
	if err != nil {
		return targetResult{}, err
	}

	res := targetResult{
		label:       label,
		addr:        addr,
		certKey:     "unknown",
		signature:   "unknown",
		keyExchange: "unknown",
		cipher:      "unknown",
	}

	for _, f := range certFindings {
		if f.KeySize != nil {
			res.certKey = fmt.Sprintf("%s %d-bit", f.Algorithm, *f.KeySize)
		} else {
			res.signature = f.Algorithm
		}
	}
	for _, f := range netFindings {
		switch f.Usage {
		case "key_exchange":
			kex := f.Algorithm
			if f.KeySize != nil {
				kex = fmt.Sprintf("%s %d-bit", f.Algorithm, *f.KeySize)
			}
			// Include the exact negotiated TLS group reported by the probe log if present.
			if group := extractGroup(string(probeOutput)); group != "" && !strings.EqualFold(group, kex) {
				kex = fmt.Sprintf("%s (%s)", kex, group)
			}
			res.keyExchange = kex
		case "encryption":
			if f.KeySize != nil {
				res.cipher = fmt.Sprintf("%s-%d", f.Algorithm, *f.KeySize)
			} else {
				res.cipher = f.Algorithm
			}
		}
	}

	tlsVer, tls12, err := checkTLSVersions(addr, absCA)
	if err != nil {
		return targetResult{}, err
	}
	res.tlsVersion = tlsVer
	res.tls12Supported = tls12
	return res, nil
}

func readFindings(path string) ([]finding, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []finding
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func extractGroup(probeLog string) string {
	const marker = "key exchange "
	idx := strings.Index(probeLog, marker)
	if idx < 0 {
		return ""
	}
	rest := probeLog[idx+len(marker):]
	if end := strings.IndexAny(rest, ";\r\n"); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}

func checkTLSVersions(addr, caFile string) (negotiated string, tls12Status string, err error) {
	pemData, err := os.ReadFile(caFile)
	if err != nil {
		return "", "", err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return "", "", fmt.Errorf("no valid PEM certificate in %s", caFile)
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS10,
	})
	if err != nil {
		return "", "", err
	}
	state := conn.ConnectionState()
	_ = conn.Close()
	negotiated = tls.VersionName(state.Version)

	c12, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	if err == nil {
		_ = c12.Close()
		tls12Status = "Accepted"
	} else {
		tls12Status = "Rejected"
	}
	return negotiated, tls12Status, nil
}

func renderMarkdown(before, after targetResult) string {
	var sb strings.Builder
	sb.WriteString("# Hybrid Handshake Test: Before vs After\n\n")
	fmt.Fprintf(&sb, "Generated by `test-nginx/compare.go` on %s UTC.\n\n", time.Now().UTC().Format("2006-01-02 15:04:05"))
	sb.WriteString("| Field | Before (weak, `" + before.addr + "`) | After (hardened, `" + after.addr + "`) |\n")
	sb.WriteString("|---|---|---|\n")
	fmt.Fprintf(&sb, "| Certificate key | %s | %s |\n", before.certKey, after.certKey)
	fmt.Fprintf(&sb, "| Certificate signature | %s | %s |\n", before.signature, after.signature)
	fmt.Fprintf(&sb, "| Key exchange | %s | %s |\n", before.keyExchange, after.keyExchange)
	fmt.Fprintf(&sb, "| Cipher (Go TLS 1.3 client) | %s | %s |\n", before.cipher, after.cipher)
	fmt.Fprintf(&sb, "| TLS version (default) | %s | %s |\n", before.tlsVersion, after.tlsVersion)
	fmt.Fprintf(&sb, "| TLS 1.2 fallback | %s | %s |\n", before.tls12Supported, after.tls12Supported)
	sb.WriteString("\n## Re-run\n\n")
	sb.WriteString("From `CryptoBOM-Guard/test-nginx` (with both containers running on `8443` and `8444`):\n\n")
	sb.WriteString("```powershell\n")
	sb.WriteString("go run compare.go\n")
	sb.WriteString("```\n")
	return sb.String()
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}
