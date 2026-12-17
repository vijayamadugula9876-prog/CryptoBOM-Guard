import json
import os
SIGNATURES = [
    (b"EVP_md5", "MD5", 128, "hash"),
    (b"EVP_sha1", "SHA-1", 160, "hash"),
    (b"RSA_public_decrypt", "RSA", 1024, "signature"),
    (b"AES_128_ECB", "AES", 128, "encryption"),
    (b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", "RSA", 1024, "signature"),
]
findings = []
for filename in sorted(os.listdir("testrepo")):
    if not filename.endswith(".bin"):
        continue
    filepath = f"testrepo/{filename}"
    service = "payment-service" if "payment" in filename else "auth-service"
    with open(filepath, "rb") as f:
        data = f.read()
        for sig, algo, key_size, usage in SIGNATURES:
            if sig in data:
                findings.append({
                    "service": service,
                    "algorithm": algo,
                    "key_size": key_size,
                    "usage": usage,
                    "source": "binary",
                    "location": f"{filepath}:{'OID_2A864886F70D010101' if sig.startswith(b'\x2a') else sig.decode()}",
                    "confidence": "high",
                })
os.makedirs("out", exist_ok=True)
with open("out/binary.json", "w", encoding="utf-8") as out:
    json.dump(findings, out, indent=2)
print(f"Wrote {len(findings)} findings to out/binary.json")    