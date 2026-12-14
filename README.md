# CryptoBOM-Guard

## How the parts connect
Each scanner writes a JSON list of findings into `out/`. Scanners never call each other.

| Who | Folder | Writes |
|---|---|---|
| A | source-scanner/ | out/source.json |
| B | binary-scanner/, testrepo/ | out/binary.json |
| C | network/ | out/network.json |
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
