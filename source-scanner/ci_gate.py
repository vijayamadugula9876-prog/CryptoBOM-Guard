
import json
import sys
from pathlib import Path

input_file = Path("out/source.json")

if not input_file.exists():
    sys.exit("CI GATE FAILED: out/source.json not found")

with input_file.open(encoding="utf-8-sig") as f:
    findings = json.load(f)


# Identify test files.
def is_test_finding(item):
    location = str(item.get("location", "")).replace("\\", "/")
    file_path = location.split(":")[0]
    file_name = Path(file_path).name

    return (
        location.startswith("testrepo/")
        or file_name.endswith("_test.go")
        or file_path == "sample_vulnerable.py"
    )


# Keep test findings in source.json,
# but exclude them from production CI enforcement.
production_findings = [
    item for item in findings
    if not is_test_finding(item)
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
