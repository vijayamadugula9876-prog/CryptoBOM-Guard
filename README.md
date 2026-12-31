# CryptoBOM-Guard

## How the parts connect
Each scanner writes a JSON list of findings into `out/`. Scanners never call each other.

| Who | Folder | Writes |
|---|---|---|
| A | source-scanner/ | out/source.json |
| B | binary-scanner/, testrepo/ | out/binary.json |
| C | network/ | out/tls-handshake.pcap, out/network.json, out/certificate.json |
| D | cbom/, dashboard/ | reads out/*.json |

## Finding fields (all required)
- service: a name listed in contract/services.json
- algorithm: capitals, e.g. RSA, ECDH, ECDSA, AES, DES, MD5, SHA-1, SHA-256, ML-KEM
- key_size: number of bits, or null if unknown
- usage: certificate, key_exchange, signature, encryption, hash
- source: code, binary, tls
- location: file:line, file path, or host:port
- confidence: high, medium, low

## Check your output
    python3 merge.py

The files now in out/ are fake samples. Replace them with real scanner output.
Change the format only after telling the whole team.

### Part C: Network scanner
See [network/README.md](network/README.md) for requirements and run instructions. From `network/`, `go run . -certificate host:443` probes an authorized TLS server once and writes negotiated cipher/key-exchange findings to `out/network.json` and leaf certificate key/signature findings to `out/certificate.json` (with normalized algorithm names such as `SHA-1`, `MD5`, and `SHA-256`). `go run . -list` and `go run . -interface ...` capture packets to `out/tls-handshake.pcap`. A passive TLS 1.3 capture cannot reveal encrypted certificate messages without authorized session secrets or endpoint telemetry.

## Known Limitations

- The current source scanner supports Python, Java, and Go. JavaScript source files are not currently supported.
- Test case `testrepo/lakshmi_javascript_md5_test.js` uses Node.js MD5 hashing. The current Python parser cannot parse JavaScript syntax, so this weak algorithm is not detected.
## How to run all scanners on one service

Pick one service name from `contract/services.json` (for example `example-test-site`), then run each scanner so all findings share the same `service` value and land in `out/`.

1. **Part A — Source scanner** (from repo root, once `lakshmi-treesitter` is merged):
   ```powershell
   python source-scanner/parser.py --input sample_vulnerable.py --service example-test-site --output out/source.json
   ```
2. **Part B — Binary scanner:**
   Write its output to `out/binary.json` using the same `--service` value (`example-test-site`). *(This branch currently keeps the sample `out/binary.json` until `binary-scanner/` is merged.)*
3. **Part C — Network scanner** (writes both `out/network.json` and `out/certificate.json` in one handshake):
   ```powershell
   cd network
   # Authorized public server:
   go run . -certificate host:443 -service example-test-site
   # Or local weak-TLS test server (after: docker compose -f test-nginx/docker-compose.yml up -d):
   go run . -certificate localhost:8443 -ca-file ../test-nginx/certs/cert.pem -service example-test-site
   ```
4. **Validate and merge all findings** (from repo root):
   ```powershell
   cd ..
   python3 merge.py
   ```
   This validates every file in `out/*.json` against the 7 required fields and `contract/services.json`, then writes `out/merged.json` ready for Part D (`cbom/` and `dashboard/`).
5. **Optional — Preview/open remediation PR** (see [pr-bot/README.md](pr-bot/README.md)):
   ```powershell
   cd pr-bot
   go run . -repo <your-user>/<your-test-repo> -dry-run
   ```
