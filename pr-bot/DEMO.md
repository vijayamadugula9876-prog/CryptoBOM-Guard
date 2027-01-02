# Day 14 Demo Script (~3 minutes)

Exact PowerShell commands for recording the CryptoBOM-Guard Part C end-to-end demo.

> **Before recording:** Start **Docker Desktop** and wait until it shows **Engine running**. Never show a GitHub token on screen, and save the recorded video **outside** the Git repository.

---

## Part 1 — Start weak server & run probe (~1 min)

```powershell
# 1. Start the weak RSA 1024 nginx server (OpenSSL 3.5+, port 8443)
cd C:\Users\kavin\OneDrive\Documents\ChatGPT\CryptoBOM\CryptoBOM-Guard\test-nginx
docker compose up -d
docker compose logs --tail 15

# 2. Optional: prove certificate checking stays ON (fails without -ca-file)
cd ..\network
go run . -certificate localhost:8443 -service example-test-site

# 3. Probe with -ca-file (strict verification enabled)
go run . -certificate localhost:8443 -ca-file ../test-nginx/certs/cert.pem -service example-test-site

# 4. Show generated findings (RSA 1024 + X25519MLKEM768 / ML-KEM)
Get-Content ..\out\certificate.json
Get-Content ..\out\network.json
```

What to highlight:
- Logs confirm `OpenSSL 3.5.10` and `X25519MLKEM768 supported`.
- `out/certificate.json`: `"algorithm": "RSA"`, `"key_size": 1024`, `"algorithm": "SHA-256"`.
- `out/network.json`: `"algorithm": "AES"`, `"key_size": 128`, `"algorithm": "ML-KEM"`.

---

## Part 2 — Show hardened config & `BEFORE_AFTER.md` (~1 min)

```powershell
# 5. Show the hardened TLS 1.3 nginx config
cd ..\test-nginx
Get-Content fixed\nginx.conf

# 6. Show the before/after comparison table
Get-Content BEFORE_AFTER.md
```

*(Optional, if the hardened container `cryptobom-nginx-fixed` is also running on `8444`, re-run the table live:)*
```powershell
docker start cryptobom-nginx-fixed
go run compare.go
```

What to highlight:
- `ssl_protocols TLSv1.3;` (TLS 1.2 fallback changes from **Accepted** → **Rejected**)
- `ssl_ecdh_curve X25519MLKEM768;` (kept on both)
- Certificate key upgrades from **RSA 1024-bit** → **RSA 3072-bit**
- `@SECLEVEL=1` downgrade removed (OpenSSL stays at default `SECLEVEL=2`)

---

## Part 3 — Show the PR bot & draft PR on the test repo (~1 min)

```powershell
# 7. Preview the PR bot output safely (no token needed on screen)
cd ..\pr-bot
go run . -repo Kavin2k7/test -dry-run
```

Then open the live draft pull request in your browser:
- **https://github.com/Kavin2k7/test/pull/1**

Show:
- **Draft** status and target branch (`cryptobom-fix/nginx-tls-20261224-165729` → `main`)
- PR description (weak RSA 1024 callout, findings table, config change summary, manual cert note)
- **Files changed** tab (`test-nginx/nginx.conf`, `+39 / -6`)

---

## Cleanup after recording

```powershell
cd C:\Users\kavin\OneDrive\Documents\ChatGPT\CryptoBOM\CryptoBOM-Guard\test-nginx
docker compose down
docker rm -f cryptobom-nginx-fixed
```

---

## How PR #1 was opened (reference only — do not run with a token visible on screen)

```powershell
# Requires a fine-grained PAT scoped only to Kavin2k7/test
# (Contents: Read and write, Pull requests: Read and write)
cd C:\Users\kavin\OneDrive\Documents\ChatGPT\CryptoBOM\CryptoBOM-Guard\pr-bot
$env:GITHUB_TOKEN = Read-Host "Paste token"
go run . -repo Kavin2k7/test
Remove-Item Env:GITHUB_TOKEN
```

---

## Error-handling test results (wrong token & missing repo)

Added unit tests in `pr-bot/main_test.go` (`TestRunWrongTokenFails`, `TestRunMissingRepoOnGitHubFails`, and empty repo check in `TestValidateRepo`) and ran `go test -v .` and CLI checks:

| Case | Result | Details |
|---|---|---|
| Missing `-repo` flag (`go run .`) | Exit code `1` | Prints `error: -repo is required (e.g. -repo your-user/cryptobom-pr-test)` and makes no API calls. |
| Empty/invalid repo name (`validateRepo`) | Pass | Rejects `""`, strings without `/`, and `vijayamadugula9876-prog/CryptoBOM-Guard` (unless `-allow-main-repo` is passed). |
| Missing GitHub repo on API (`TestRunMissingRepoOnGitHubFails`, HTTP `404`) | Pass | Fails on `fetch base branch` with HTTP `404`; does not create a branch or open a PR. |
| Wrong GitHub token (`TestRunWrongTokenFails`, HTTP `401`) | Pass | Fails with `401` and `Bad credentials`, does **not** leak the token in the error output, and does not create a branch or open a PR. |
| Missing `GITHUB_TOKEN` env var (`TestRunMissingTokenFails`) | Pass | Fails cleanly naming the unset env var without making API calls. |

Verified with:
```text
=== RUN   TestValidateRepo
--- PASS: TestValidateRepo (0.00s)
=== RUN   TestBuildPRBodyHighlightsWeakRSA1024
--- PASS: TestBuildPRBodyHighlightsWeakRSA1024 (0.00s)
=== RUN   TestRunEndToEndWithMockGitHub
Opened PR #7: https://github.com/alice/test-repo/pull/7
--- PASS: TestRunEndToEndWithMockGitHub (0.01s)
=== RUN   TestRunMissingTokenFails
--- PASS: TestRunMissingTokenFails (0.00s)
=== RUN   TestRunWrongTokenFails
--- PASS: TestRunWrongTokenFails (0.00s)
=== RUN   TestRunMissingRepoOnGitHubFails
--- PASS: TestRunMissingRepoOnGitHubFails (0.00s)
PASS
ok  	github.com/vijayamadugula9876-prog/CryptoBOM-Guard/pr-bot	0.880s
```
