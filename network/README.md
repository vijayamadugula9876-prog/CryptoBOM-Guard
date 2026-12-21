# Week 1 network capture (Part C)

This Go utility can passively record packets with libpcap or actively connect to an authorized TLS server to inspect both the negotiated TLS parameters and leaf certificate in one run. The probe writes cipher and key-exchange findings to `../out/network.json` and certificate public key type, key size, and normalized signature algorithm findings (`SHA-1`, `MD5`, `SHA-256`, etc.) to `../out/certificate.json`. It does not save private key material.

The JSON output must follow the shared contract in `../README.md`: `service`, `algorithm`, `key_size`, `usage`, `source`, `location`, and `confidence`. Keep the sample in `out/network.json` unchanged until a real capture has been parsed and mapped to a service listed in `../contract/services.json`.

## Requirements

- Go 1.25 or newer (required for `tls.ConnectionState.CurveID`)
- Npcap installed on Windows (or libpcap on Linux/macOS). A native Windows build also needs the Npcap SDK and a C compiler for Go cgo; on Linux, install the libpcap development package.
- Permission to capture on the selected network interface; Windows may require an elevated terminal
- An authorized TLS connection on the interface during the capture window

## Capture a handshake

From this directory, list interfaces:

```powershell
go run . -list
```

Start the capture using the interface name shown by that command. For a test connection, open another terminal and connect to an authorized HTTPS service while the capture runs.

```powershell
go run . -interface "\Device\NPF_{INTERFACE-GUID}" -filter "tcp port 443" -duration 20s -output ../out/tls-handshake.pcap
```

Use a narrower filter when you know the server IP:

```powershell
go run . -interface "\Device\NPF_{INTERFACE-GUID}" -filter "host 203.0.113.10 and tcp port 443" -duration 20s -output ../out/tls-handshake.pcap
```

The interface name and IP above are examples; replace them with your capture interface and an authorized target. The capture records packets matched during the time window, so generate the test HTTPS connection while it is running.

## Probe a TLS server (network.json + certificate.json)

From this directory, pass a TLS server as `host:port`. The service must exist in `../contract/services.json`; the default is `example-test-site`.

```powershell
go run . -certificate example-test-site:443
```

To select another contracted service or output locations:

```powershell
go run . -certificate example-test-site:443 -service example-test-site -network-output ../out/network.json -certificate-output ../out/certificate.json -timeout 10s
```

To probe a local/self-signed test server (for example the weak RSA 1024 nginx container in `../test-nginx/`) without disabling TLS certificate verification, pass `-ca-file`:

```powershell
go run . -certificate localhost:8443 -ca-file ../test-nginx/certs/cert.pem -service example-test-site
```

`-ca-file` adds the PEM certificate(s) to the trusted root pool while keeping `InsecureSkipVerify` off (chain and hostname checks remain enforced).

A single TLS handshake writes both files without overwriting each other:
- `../out/network.json`: negotiated encryption cipher (e.g. `AES` with bit size) and key exchange algorithm (e.g. `ML-KEM`, `ECDH`, or `RSA`).
- `../out/certificate.json`: leaf certificate public key algorithm and bit size, and the normalized signature algorithm (`MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`, `Ed25519`, with null key size).

Paths are relative to the `network` directory by default, so `../out/network.json` and `../out/certificate.json` resolve to the shared `out/` directory.

## Inspect the saved capture

If Wireshark/TShark is installed, inspect handshake fields with:

```powershell
tshark -r ../out/tls-handshake.pcap -Y "tls.handshake" -T fields -e frame.number -e ip.src -e ip.dst -e tls.handshake.type -e tls.handshake.ciphersuite -e tls.handshake.certificate
```

TLS 1.3 encrypts most handshake messages after ServerHello, so a passive packet capture may not expose certificate details. Certificate extraction for TLS 1.3 requires authorized session secrets or an endpoint telemetry source. Record that limitation in the finding rather than guessing metadata.

