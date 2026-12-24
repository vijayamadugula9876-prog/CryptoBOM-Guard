import json
import sys
from pathlib import Path

input_file = Path("out/source.json")

if not input_file.exists():
    sys.exit("CI GATE FAILED: out/source.json not found")

with input_file.open(encoding="utf-8-sig") as f:
    findings = json.load(f)

broken_algorithms = {"MD5", "SHA-1", "DES", "RC4"}
broken = []

for item in findings:
    algorithm = str(item.get("algorithm", "")).upper()
    key_size = item.get("key_size")

    is_broken = algorithm in broken_algorithms
    if algorithm == "RSA" and isinstance(key_size, int) and key_size < 2048:
        is_broken = True

    if is_broken:
        broken.append(item)

if broken:
    print("CI GATE FAILED: Broken now cryptographic findings detected:")
    for item in broken:
        print(
            f"- {item.get('algorithm')} "
            f"(key size: {item.get('key_size')}) "
            f"at {item.get('location')}"
        )
    sys.exit(1)

print(f"CI GATE PASSED: {len(findings)} findings checked. No Broken now algorithms.")
