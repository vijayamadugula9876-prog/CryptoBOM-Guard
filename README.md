# CryptoBOM-Guard

## How the parts connect
Each scanner writes a JSON list of findings into `out/`. Scanners never call each other.

| Who | Folder | Writes |
|---|---|---|
| A | source-scanner/ | out/source.json |
| B | binary-scanner/, testrepo/ | out/binary.json |
| C | network/ | out/tls-handshake.pcap, then out/network.json |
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

### Part C: Week 1 TLS capture
See [network/README.md](network/README.md) for requirements and capture steps. The Go/libpcap utility saves an authorized TLS packet capture to out/tls-handshake.pcap. The next step is to extract negotiated cipher-suite and certificate metadata and map it into the shared finding fields above. A passive TLS 1.3 capture cannot reveal encrypted certificate messages without authorized session secrets or endpoint telemetry.
