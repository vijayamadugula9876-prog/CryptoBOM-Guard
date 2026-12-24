
import json
import sys
from pathlib import Path

input_file = Path("out/source.json")

if not input_file.exists():
    sys.exit("CI GATE FAILED: out/source.json not found")

with input_file.open(encoding="utf-8-sig") as f:
    findings = json.load(f)

# Keep testrepo findings in source.json,
# but exclude them from CI enforcement.
production_findings = [
    item for item in findings
    if not str(item.get("location", "")).replace("\\", "/").startswith("testrepo/")
]

broken_algorithms = {
    "MD5",
    "SHA-1",
    "DES",
    "3DES",
    "RC4",
    "AES-ECB"
}

broken = []

for item in production_findings:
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

print(
    f"CI GATE PASSED: {len(production_findings)} production findings checked. "
    f"{len(findings)} total findings retained."
)
