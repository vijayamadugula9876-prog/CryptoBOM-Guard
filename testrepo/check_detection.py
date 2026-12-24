"""Compare what the scanners found (out/*.json) with the planted weaknesses list.

Run from the repo root:  python testrepo/check_detection.py
For TLS findings the server address (location) must match the "file" field exactly.
A weakness counts as found when a finding has the same file name, algorithm and key size
(and the same line number, for source code). Service names are not compared.
"""
import json
import sys
from pathlib import Path

planted = json.load(open("testrepo/planted_weaknesses.json", encoding="utf-8-sig"))["planted_weaknesses"]
findings = []
for name in ("source", "binary", "network", "certificate"):
    path = Path(f"out/{name}.json")
    if path.exists():
        findings += json.load(open(path, encoding="utf-8-sig"))


def found(w):
    for f in findings:
        if f.get("source") == "tls":
            # TLS findings: the location is the server, for example "localhost:8443"
            if f["location"] == w["file"] and f["algorithm"] == w["algorithm"] and f["key_size"] == w["key_size"]:
                return True
            continue
        file_part, _, line = f["location"].rpartition(":")
        if not line.isdigit():
            # binary findings look like "file.bin:EVP_md5" (symbol, not a line number)
            file_part, line = (file_part or f["location"]), None
        same_file = Path(file_part).name == Path(w["file"]).name
        same_line = w["line"] is None or (line is not None and int(line) == w["line"])
        if same_file and same_line and f["algorithm"] == w["algorithm"] and f["key_size"] == w["key_size"]:
            return True
    return False


layers = {}
for w in planted:
    hit = found(w)
    layers.setdefault(w["layer"], []).append((w, hit))

total = hits = 0
for layer, items in layers.items():
    got = sum(h for _, h in items)
    total += len(items); hits += got
    print(f"{layer}: {got}/{len(items)} found")
    for w, h in items:
        where = f'{w["file"]}' + (f':{w["line"]}' if w["line"] else "")
        print(f'   {"found  " if h else "MISSING"} {w["id"]}  {w["algorithm"]} {w["key_size"]}  {where}')
print(f"\nDetection: {hits}/{total} ({round(100 * hits / total)}%)")
sys.exit(0 if hits == total else 1)
