# Source Scanner

CryptoBOM-Guard provides static source-code scanners for Python, Java, Go, and JavaScript.

## Requirements

Use Python 3.12 and install dependencies:

    pip install -r requirements.txt

## Running the scanners

Run commands from the project root.

### Python

    python source-scanner/parser.py --input path/to/file.py --output out/python.json

Detects: MD5, SHA-1, RSA, DES, 3DES, AES-ECB.

### Java

    python source-scanner/java_scanner.py --input path/to/File.java --output out/java.json

Detects: MD5, SHA-1, DES, RC4.

### Go

    python source-scanner/go_scanner.py --input path/to/file.go --output out/go.json

Detects: MD5, SHA-1, DES, 3DES, RC4, RSA.

### JavaScript

    python source-scanner/javascript_scanner.py --input path/to/file.js --output out/javascript.json

Detects: MD5.

## CI Gate

    python source-scanner/ci_gate.py

The gate rejects MD5, SHA-1, DES, 3DES, RC4, AES-ECB, and RSA keys smaller than 2048 bits in production findings. Test findings are retained but excluded from enforcement.

## Limitations

- Dynamically constructed algorithm names may not be detected.
- Unsupported aliases, wrappers, and indirect calls may be missed.
- Python RSA key-size detection supports simple constants and variable aliases.
- Go variable resolution supports simple assignments and aliases.
- Java scanning uses pattern matching and may miss complex code.
- JavaScript scanning currently detects basic `crypto.createHash('md5')` usage.
- Static scanning does not inspect runtime behavior.