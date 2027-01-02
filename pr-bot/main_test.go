package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRepo(t *testing.T) {
	if err := validateRepo("alice/cryptobom-test", false); err != nil {
		t.Fatalf("expected valid test repo, got %v", err)
	}
	if err := validateRepo("", false); err == nil {
		t.Fatal("expected error for empty repo name")
	}
	if err := validateRepo("invalid-repo", false); err == nil {
		t.Fatal("expected error for missing slash")
	}
	if err := validateRepo("vijayamadugula9876-prog/CryptoBOM-Guard", false); err == nil {
		t.Fatal("expected main team repo to be rejected by default")
	}
	if err := validateRepo("vijayamadugula9876-prog/CryptoBOM-Guard", true); err != nil {
		t.Fatalf("expected main repo allowed when overridden, got %v", err)
	}
}

func TestBuildPRBodyHighlightsWeakRSA1024(t *testing.T) {
	size1024 := 1024
	size128 := 128
	findings := []finding{
		{Service: "example-test-site", Algorithm: "RSA", KeySize: &size1024, Usage: "certificate", Source: "tls", Location: "localhost:8443", Confidence: "high"},
		{Service: "example-test-site", Algorithm: "AES", KeySize: &size128, Usage: "encryption", Source: "tls", Location: "localhost:8443", Confidence: "high"},
		{Service: "example-test-site", Algorithm: "ML-KEM", KeySize: nil, Usage: "key_exchange", Source: "tls", Location: "localhost:8443", Confidence: "high"},
	}

	body := buildPRBody(findings, "test-nginx/nginx.conf")
	for _, want := range []string{
		"weak RSA key size (1024-bit",
		"TLS 1.3 only",
		"X25519MLKEM768",
		"RSA 3072+",
		"| example-test-site | RSA | 1024 |",
		"| example-test-site | ML-KEM | null |",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PR body missing %q:\n%s", want, body)
		}
	}
}

func TestRunEndToEndWithMockGitHub(t *testing.T) {
	const testToken = "test-placeholder-token-value"
	t.Setenv("TEST_GH_TOKEN", testToken)

	var (
		createdBranch string
		baseSHA       = "abc123base"
		committedConf string
		committedSHA  string
		openedPR      map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+testToken {
			t.Errorf("bad Authorization header: %q", got)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/alice/test-repo/git/ref/heads/main":
			_ = json.NewEncoder(w).Encode(map[string]any{"object": map[string]string{"sha": baseSHA}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/alice/test-repo/git/refs":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			createdBranch = req["ref"]
			if req["sha"] != baseSHA {
				t.Errorf("branch created from %q, want %q", req["sha"], baseSHA)
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": createdBranch})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/alice/test-repo/contents/test-nginx/nginx.conf":
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "old-file-sha"})
		case r.Method == http.MethodPut && r.URL.Path == "/repos/alice/test-repo/contents/test-nginx/nginx.conf":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			decoded, _ := base64.StdEncoding.DecodeString(req["content"])
			committedConf = string(decoded)
			committedSHA = req["sha"]
			_ = json.NewEncoder(w).Encode(map[string]any{"content": map[string]string{"path": "test-nginx/nginx.conf"}})
		case r.Method == http.MethodPost && r.URL.Path == "/repos/alice/test-repo/pulls":
			_ = json.NewDecoder(r.Body).Decode(&openedPR)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "html_url": "https://github.com/alice/test-repo/pull/7"})
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.json")
	confPath := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(certPath, []byte(`[{"service":"example-test-site","algorithm":"RSA","key_size":1024,"usage":"certificate","source":"tls","location":"localhost:8443","confidence":"high"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	wantConf := "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"
	if err := os.WriteFile(confPath, []byte(wantConf), 0644); err != nil {
		t.Fatal(err)
	}

	err := run(context.Background(), config{
		repo:          "alice/test-repo",
		baseBranch:    "main",
		newBranch:     "cryptobom-fix/test-branch",
		findingPaths:  []string{certPath},
		nginxConfPath: confPath,
		targetPath:    "test-nginx/nginx.conf",
		prTitle:       "Fix weak RSA 1024 TLS config",
		draft:         true,
		tokenEnv:      "TEST_GH_TOKEN",
		apiURL:        srv.URL,
	})
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}

	if createdBranch != "refs/heads/cryptobom-fix/test-branch" {
		t.Fatalf("unexpected created branch: %q", createdBranch)
	}
	if committedSHA != "old-file-sha" {
		t.Fatalf("expected existing file sha 'old-file-sha', got %q", committedSHA)
	}
	if committedConf != wantConf {
		t.Fatalf("committed conf mismatch: %q", committedConf)
	}
	if openedPR["head"] != "cryptobom-fix/test-branch" || openedPR["base"] != "main" || openedPR["draft"] != true {
		t.Fatalf("unexpected PR payload: %+v", openedPR)
	}
}

func TestRunMissingTokenFails(t *testing.T) {
	t.Setenv("MISSING_TEST_TOKEN", "")

	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.json")
	confPath := filepath.Join(dir, "nginx.conf")
	_ = os.WriteFile(certPath, []byte(`[{"service":"s","algorithm":"RSA","key_size":1024,"usage":"certificate","source":"tls","location":"localhost:8443","confidence":"high"}]`), 0644)
	_ = os.WriteFile(confPath, []byte("ssl_protocols TLSv1.3;\n"), 0644)

	err := run(context.Background(), config{
		repo:          "alice/test-repo",
		baseBranch:    "main",
		newBranch:     "b",
		findingPaths:  []string{certPath},
		nginxConfPath: confPath,
		targetPath:    "test-nginx/nginx.conf",
		prTitle:       "t",
		tokenEnv:      "MISSING_TEST_TOKEN",
		apiURL:        "http://127.0.0.1:1",
	})
	if err == nil || !strings.Contains(err.Error(), "MISSING_TEST_TOKEN") {
		t.Fatalf("expected missing env var error, got %v", err)
	}
}

func TestRunWrongTokenFails(t *testing.T) {
	const badToken = "wrong-token-should-not-leak"
	t.Setenv("WRONG_TEST_TOKEN", badToken)

	var branchCalled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			branchCalled = true
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Bad credentials"})
	}))
	defer srv.Close()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.json")
	confPath := filepath.Join(dir, "nginx.conf")
	_ = os.WriteFile(certPath, []byte(`[{"service":"s","algorithm":"RSA","key_size":1024,"usage":"certificate","source":"tls","location":"localhost:8443","confidence":"high"}]`), 0644)
	_ = os.WriteFile(confPath, []byte("ssl_protocols TLSv1.3;\n"), 0644)

	err := run(context.Background(), config{
		repo:          "alice/test-repo",
		baseBranch:    "main",
		newBranch:     "cryptobom-fix/wrong-token",
		findingPaths:  []string{certPath},
		nginxConfPath: confPath,
		targetPath:    "test-nginx/nginx.conf",
		prTitle:       "t",
		tokenEnv:      "WRONG_TEST_TOKEN",
		apiURL:        srv.URL,
	})
	if err == nil {
		t.Fatal("expected error for wrong token (HTTP 401)")
	}
	if !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "Bad credentials") {
		t.Fatalf("expected 401 Bad credentials error, got %v", err)
	}
	if strings.Contains(err.Error(), badToken) {
		t.Fatalf("error leaked token value: %v", err)
	}
	if branchCalled {
		t.Fatal("must not attempt to create a branch when authentication fails")
	}
}

func TestRunMissingRepoOnGitHubFails(t *testing.T) {
	t.Setenv("TEST_GH_TOKEN_404", "placeholder-token")

	var branchCalled bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			branchCalled = true
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": "Not Found"})
	}))
	defer srv.Close()

	dir := t.TempDir()
	certPath := filepath.Join(dir, "certificate.json")
	confPath := filepath.Join(dir, "nginx.conf")
	_ = os.WriteFile(certPath, []byte(`[{"service":"s","algorithm":"RSA","key_size":1024,"usage":"certificate","source":"tls","location":"localhost:8443","confidence":"high"}]`), 0644)
	_ = os.WriteFile(confPath, []byte("ssl_protocols TLSv1.3;\n"), 0644)

	err := run(context.Background(), config{
		repo:          "alice/does-not-exist",
		baseBranch:    "main",
		newBranch:     "cryptobom-fix/missing-repo",
		findingPaths:  []string{certPath},
		nginxConfPath: confPath,
		targetPath:    "test-nginx/nginx.conf",
		prTitle:       "t",
		tokenEnv:      "TEST_GH_TOKEN_404",
		apiURL:        srv.URL,
	})
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 error for missing repository, got %v", err)
	}
	if branchCalled {
		t.Fatal("must not attempt to create a branch when repository is missing")
	}
}
