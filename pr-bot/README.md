# Auto-fix PR bot (Day 10)

Zero-dependency Go tool that reads CryptoBOM-Guard findings (`out/certificate.json`, `out/network.json`) and a hardened `nginx.conf`, creates a new branch on GitHub, commits the config, and opens a **draft pull request** explaining the fix.

## Security rules
- **Never** hardcode or commit a GitHub token. The bot reads the token exclusively from an environment variable (`GITHUB_TOKEN` by default, or change the variable name via `-token-env`).
- The main team repository (`vijayamadugula9876-prog/CryptoBOM-Guard`) is blocked by default so you always test on your own repo first.
- Pull requests default to **draft** mode (`-draft=true`) for human review before merging.
- Use a fine-grained Personal Access Token scoped **only** to your test repository with **Contents: Read and write** and **Pull requests: Read and write** permissions.

## 1. Dry run (no token, no API calls)

From `CryptoBOM-Guard/pr-bot`:

```powershell
go run . -repo your-username/your-test-repo -dry-run
```

## 2. Open a draft PR on your test repo

Create an empty/sample test repo on GitHub (with a `main` branch), then run in PowerShell:

```powershell
$env:GITHUB_TOKEN = "<your-fine-grained-pat>"
go run . -repo your-username/your-test-repo
```

When finished, clear the token from your session:

```powershell
Remove-Item Env:GITHUB_TOKEN
```

## Options

| Flag | Default | Description |
|---|---|---|
| `-repo` | *(required)* | Target GitHub repo (`owner/name`) |
| `-base` | `main` | Base branch |
| `-branch` | `cryptobom-fix/nginx-tls-<timestamp>` | New branch name |
| `-findings` | `../out/certificate.json,../out/network.json` | Comma-separated finding JSON files |
| `-config` | `../test-nginx/fixed/nginx.conf` | Hardened `nginx.conf` to commit |
| `-target-path` | `test-nginx/nginx.conf` | Destination path in the target repo |
| `-title` | `Harden nginx TLS config based on CryptoBOM-Guard findings` | PR title |
| `-draft` | `true` | Open as draft PR |
| `-dry-run` | `false` | Preview PR body without calling GitHub |
| `-token-env` | `GITHUB_TOKEN` | Env var name holding the GitHub token |
| `-allow-main-repo` | `false` | Override safety check blocking the main team repo |

## Tests

```powershell
go test -v .
go vet .
```
