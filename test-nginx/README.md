# Weak TLS nginx test service (TEST USE ONLY)

This service runs `nginx` on `alpine:3.22` (OpenSSL 3.5+) listening on `127.0.0.1:8443` with:
- A generated self-signed **RSA 1024** certificate (weak, **test use only**)
- `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1` so modern clients negotiate `X25519MLKEM768`
- `SECLEVEL=1` via `openssl-test.cnf` and `ssl_ciphers DEFAULT@SECLEVEL=1;` so OpenSSL 3.5 accepts the 1024-bit RSA test key

Generated certificates and private keys are written to `test-nginx/certs/` and ignored by Git.

## Start the test server

From `CryptoBOM-Guard/test-nginx`:

```powershell
docker compose up --build -d
docker compose logs
```

## Probe with strict certificate verification (`-ca-file`)

From `CryptoBOM-Guard/network`:

```powershell
go run . -certificate localhost:8443 -ca-file ../test-nginx/certs/cert.pem -service example-test-site
```

This keeps TLS verification enabled (never sets `InsecureSkipVerify`), trusts `test-nginx/certs/cert.pem`, and writes:
- `../out/network.json` (`AES`, `ML-KEM`)
- `../out/certificate.json` (`RSA` 1024, `SHA-256`)

## Stop the test server

```powershell
docker compose down
```
