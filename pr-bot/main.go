// pr-bot reads CryptoBOM-Guard findings and a hardened nginx.conf, creates a
// new branch in a GitHub repository, commits the config, and opens a pull request.
// It reads the GitHub token exclusively from an environment variable (never hardcoded).
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const mainTeamRepo = "vijayamadugula9876-prog/cryptobom-guard"

type finding struct {
	Service    string `json:"service"`
	Algorithm  string `json:"algorithm"`
	KeySize    *int   `json:"key_size"`
	Usage      string `json:"usage"`
	Source     string `json:"source"`
	Location   string `json:"location"`
	Confidence string `json:"confidence"`
}

type config struct {
	repo          string
	baseBranch    string
	newBranch     string
	findingPaths  []string
	nginxConfPath string
	targetPath    string
	prTitle       string
	draft         bool
	dryRun        bool
	allowMainRepo bool
	tokenEnv      string
	apiURL        string
}

type githubClient struct {
	apiURL string
	token  string
	repo   string
	http   *http.Client
}

type pullRequestResult struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
}

func main() {
	repo := flag.String("repo", "", "target GitHub repository in owner/name format (use a test repo first)")
	base := flag.String("base", "main", "base branch to branch from and open the PR against")
	branch := flag.String("branch", "", "new branch name (defaults to cryptobom-fix/nginx-tls-<timestamp>)")
	findingsFlag := flag.String("findings", "../out/certificate.json,../out/network.json", "comma-separated finding JSON files")
	nginxConf := flag.String("config", "../test-nginx/fixed/nginx.conf", "path to the hardened nginx.conf")
	targetPath := flag.String("target-path", "test-nginx/nginx.conf", "file path to create or update in the target repo")
	title := flag.String("title", "Harden nginx TLS config based on CryptoBOM-Guard findings", "pull request title")
	draft := flag.Bool("draft", true, "open the pull request as a draft for human review")
	dryRun := flag.Bool("dry-run", false, "print the branch, title, and PR description without calling GitHub")
	allowMainRepo := flag.Bool("allow-main-repo", false, "allow targeting vijayamadugula9876-prog/CryptoBOM-Guard (disabled by default)")
	tokenEnv := flag.String("token-env", "GITHUB_TOKEN", "environment variable holding the GitHub token")
	apiURL := flag.String("api-url", "https://api.github.com", "GitHub REST API base URL")
	flag.Parse()

	if strings.TrimSpace(*repo) == "" {
		exitErr(errors.New("-repo is required (e.g. -repo your-user/cryptobom-pr-test)"))
	}
	if err := validateRepo(*repo, *allowMainRepo); err != nil {
		exitErr(err)
	}
	newBranch := strings.TrimSpace(*branch)
	if newBranch == "" {
		newBranch = fmt.Sprintf("cryptobom-fix/nginx-tls-%s", time.Now().UTC().Format("20060102-150405"))
	}

	paths := splitCSV(*findingsFlag)
	if len(paths) == 0 {
		exitErr(errors.New("-findings must include at least one JSON file"))
	}

	cfg := config{
		repo:          strings.TrimSpace(*repo),
		baseBranch:    strings.TrimSpace(*base),
		newBranch:     newBranch,
		findingPaths:  paths,
		nginxConfPath: *nginxConf,
		targetPath:    strings.TrimPrefix(strings.TrimSpace(*targetPath), "/"),
		prTitle:       strings.TrimSpace(*title),
		draft:         *draft,
		dryRun:        *dryRun,
		allowMainRepo: *allowMainRepo,
		tokenEnv:      strings.TrimSpace(*tokenEnv),
		apiURL:        strings.TrimRight(strings.TrimSpace(*apiURL), "/"),
	}

	if err := run(context.Background(), cfg); err != nil {
		exitErr(err)
	}
}

func run(ctx context.Context, cfg config) error {
	findings, err := loadFindings(cfg.findingPaths)
	if err != nil {
		return err
	}
	confBytes, err := os.ReadFile(cfg.nginxConfPath)
	if err != nil {
		return fmt.Errorf("read nginx config %q: %w", cfg.nginxConfPath, err)
	}

	body := buildPRBody(findings, cfg.targetPath)

	if cfg.dryRun {
		fmt.Printf("DRY RUN (no GitHub API calls made)\n")
		fmt.Printf("Repository:  %s\n", cfg.repo)
		fmt.Printf("Base branch: %s\n", cfg.baseBranch)
		fmt.Printf("New branch:  %s\n", cfg.newBranch)
		fmt.Printf("Target file: %s (%d bytes)\n", cfg.targetPath, len(confBytes))
		fmt.Printf("Draft PR:    %t\n", cfg.draft)
		fmt.Printf("PR title:    %s\n\n%s\n", cfg.prTitle, body)
		return nil
	}

	token := strings.TrimSpace(os.Getenv(cfg.tokenEnv))
	if token == "" {
		return fmt.Errorf("environment variable %s is not set; export a GitHub token before running (or use -dry-run)", cfg.tokenEnv)
	}

	client := &githubClient{
		apiURL: cfg.apiURL,
		token:  token,
		repo:   cfg.repo,
		http:   &http.Client{Timeout: 20 * time.Second},
	}

	baseSHA, err := client.getBranchSHA(ctx, cfg.baseBranch)
	if err != nil {
		return fmt.Errorf("fetch base branch %q: %w", cfg.baseBranch, err)
	}
	if err := client.createBranch(ctx, cfg.newBranch, baseSHA); err != nil {
		return fmt.Errorf("create branch %q: %w", cfg.newBranch, err)
	}
	existingSHA, err := client.getFileSHA(ctx, cfg.targetPath, cfg.newBranch)
	if err != nil {
		return fmt.Errorf("check existing file %q: %w", cfg.targetPath, err)
	}
	commitMsg := fmt.Sprintf("Harden %s (TLS 1.3, stronger cert guidance, X25519MLKEM768)", cfg.targetPath)
	if err := client.putFile(ctx, cfg.targetPath, cfg.newBranch, commitMsg, confBytes, existingSHA); err != nil {
		return fmt.Errorf("commit %q to branch %q: %w", cfg.targetPath, cfg.newBranch, err)
	}
	pr, err := client.createPR(ctx, cfg.prTitle, cfg.newBranch, cfg.baseBranch, body, cfg.draft)
	if err != nil {
		return fmt.Errorf("open pull request: %w", err)
	}

	fmt.Printf("Opened PR #%d: %s\n", pr.Number, pr.HTMLURL)
	return nil
}

func validateRepo(repo string, allowMain bool) error {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return fmt.Errorf("invalid -repo %q: expected owner/name", repo)
	}
	if !allowMain && strings.EqualFold(repo, mainTeamRepo) {
		return fmt.Errorf("refusing to target main team repository %q; use a test repo first (or pass -allow-main-repo explicitly)", repo)
	}
	return nil
}

func splitCSV(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadFindings(paths []string) ([]finding, error) {
	var all []finding
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read findings %q: %w", p, err)
		}
		var batch []finding
		if err := json.Unmarshal(b, &batch); err != nil {
			return nil, fmt.Errorf("parse findings %q: %w", p, err)
		}
		all = append(all, batch...)
	}
	if len(all) == 0 {
		return nil, errors.New("no findings loaded from input files")
	}
	return all, nil
}

func isWeakFinding(f finding) string {
	alg := strings.ToUpper(f.Algorithm)
	switch {
	case alg == "RSA" && f.KeySize != nil && *f.KeySize < 2048:
		return fmt.Sprintf("weak RSA key size (%d-bit; recommend RSA 3072+ or ECDSA)", *f.KeySize)
	case alg == "MD5" || alg == "SHA-1" || alg == "DES" || alg == "3DES" || alg == "RC4":
		return fmt.Sprintf("deprecated/weak algorithm (%s)", f.Algorithm)
	default:
		return ""
	}
}

func buildPRBody(findings []finding, targetPath string) string {
	var sb strings.Builder
	sb.WriteString("## Summary\n\n")
	sb.WriteString(fmt.Sprintf("Automated remediation proposal from **CryptoBOM-Guard** updating `%s` based on the latest TLS scan findings.\n\n", targetPath))

	var weak []string
	for _, f := range findings {
		if reason := isWeakFinding(f); reason != "" {
			weak = append(weak, fmt.Sprintf("- `%s` (`%s`): %s", f.Service, f.Location, reason))
		}
	}
	if len(weak) > 0 {
		sb.WriteString("## Weak findings detected\n\n")
		for _, line := range weak {
			sb.WriteString(line + "\n")
		}
		sb.WriteString("\n")
	}

	sb.WriteString("## Findings reviewed\n\n")
	sb.WriteString("| Service | Algorithm | Key size | Usage | Location | Confidence |\n")
	sb.WriteString("|---|---|---:|---|---|---|\n")
	for _, f := range findings {
		ks := "null"
		if f.KeySize != nil {
			ks = fmt.Sprintf("%d", *f.KeySize)
		}
		fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s |\n", f.Service, f.Algorithm, ks, f.Usage, f.Location, f.Confidence)
	}

	sb.WriteString("\n## What the new nginx config changes\n\n")
	sb.WriteString("- Enforces **TLS 1.3 only** (`ssl_protocols TLSv1.3;`, disabling TLS 1.0/1.1/1.2).\n")
	sb.WriteString("- Keeps hybrid post-quantum key exchange **`X25519MLKEM768`** (`ssl_ecdh_curve X25519MLKEM768;`).\n")
	sb.WriteString("- Removes `@SECLEVEL=1` downgrade so OpenSSL enforces its default security level.\n")
	sb.WriteString("- Prefers `TLS_AES_256_GCM_SHA384` (with `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256` fallback).\n")
	sb.WriteString("- Disables session tickets (`ssl_session_tickets off;`) and hides nginx version (`server_tokens off;`).\n")

	sb.WriteString("\n## Required manual action before merging\n\n")
	sb.WriteString("- Provision and install a **RSA 3072+** (or **ECDSA P-256/P-384**) certificate signed with **SHA-256** or stronger on the server (this bot only proposes the config change and never generates or commits private keys).\n")
	sb.WriteString("- Confirm OpenSSL **3.5+** is installed on the target host so `X25519MLKEM768` is supported.\n")
	sb.WriteString("- Review the diff and test against staging before merging.\n")
	return sb.String()
}

func (c *githubClient) getBranchSHA(ctx context.Context, branch string) (string, error) {
	endpoint := fmt.Sprintf("/repos/%s/git/ref/heads/%s", c.repo, escapePath(branch))
	var resp struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := c.doJSON(ctx, http.MethodGet, endpoint, nil, &resp, http.StatusOK); err != nil {
		return "", err
	}
	if resp.Object.SHA == "" {
		return "", errors.New("empty commit SHA in ref response")
	}
	return resp.Object.SHA, nil
}

func (c *githubClient) createBranch(ctx context.Context, branch, sha string) error {
	payload := map[string]string{
		"ref": "refs/heads/" + branch,
		"sha": sha,
	}
	return c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/git/refs", c.repo), payload, nil, http.StatusCreated)
}

func (c *githubClient) getFileSHA(ctx context.Context, path, ref string) (string, error) {
	endpoint := fmt.Sprintf("/repos/%s/contents/%s?ref=%s", c.repo, escapePath(path), url.QueryEscape(ref))
	var resp struct {
		SHA string `json:"sha"`
	}
	status, err := c.doJSONStatus(ctx, http.MethodGet, endpoint, nil, &resp)
	if err != nil {
		return "", err
	}
	if status == http.StatusNotFound {
		return "", nil
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP status %d", status)
	}
	return resp.SHA, nil
}

func (c *githubClient) putFile(ctx context.Context, path, branch, message string, content []byte, existingSHA string) error {
	payload := map[string]string{
		"message": message,
		"content": base64.StdEncoding.EncodeToString(content),
		"branch":  branch,
	}
	if existingSHA != "" {
		payload["sha"] = existingSHA
	}
	endpoint := fmt.Sprintf("/repos/%s/contents/%s", c.repo, escapePath(path))
	status, err := c.doJSONStatus(ctx, http.MethodPut, endpoint, payload, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return fmt.Errorf("unexpected HTTP status %d", status)
	}
	return nil
}

func (c *githubClient) createPR(ctx context.Context, title, head, base, body string, draft bool) (pullRequestResult, error) {
	payload := map[string]any{
		"title": title,
		"head":  head,
		"base":  base,
		"body":  body,
		"draft": draft,
	}
	var pr pullRequestResult
	err := c.doJSON(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/pulls", c.repo), payload, &pr, http.StatusCreated)
	return pr, err
}

func (c *githubClient) doJSON(ctx context.Context, method, endpoint string, body any, out any, wantStatus int) error {
	status, err := c.doJSONStatus(ctx, method, endpoint, body, out)
	if err != nil {
		return err
	}
	if status != wantStatus {
		return fmt.Errorf("unexpected HTTP status %d (want %d)", status, wantStatus)
	}
	return nil
}

func (c *githubClient) doJSONStatus(ctx context.Context, method, endpoint string, body any, out any) (int, error) {
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.apiURL+endpoint, reader)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "cryptobom-guard-pr-bot")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound {
		var apiErr struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(respBytes, &apiErr) == nil && apiErr.Message != "" {
			return resp.StatusCode, fmt.Errorf("GitHub API %s %s failed (%d): %s", method, endpoint, resp.StatusCode, apiErr.Message)
		}
		return resp.StatusCode, fmt.Errorf("GitHub API %s %s failed (%d)", method, endpoint, resp.StatusCode)
	}
	if out != nil && resp.StatusCode != http.StatusNotFound && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode GitHub response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}

func exitErr(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
