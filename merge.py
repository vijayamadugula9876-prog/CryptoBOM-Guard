import json, glob, sys

FIELDS = {"service", "algorithm", "key_size", "usage", "source", "location", "confidence"}
ALLOWED = {
    "usage": {"certificate", "key_exchange", "signature", "encryption", "hash"},
    "source": {"code", "binary", "tls"},
    "confidence": {"high", "medium", "low"},
}

services = json.load(open("contract/services.json"))
merged, errors = {}, []

SCANNER_FILES = {"out/source.json", "out/binary.json", "out/network.json", "out/certificate.json"}
RANK = {"low": 0, "medium": 1, "high": 2}
per_file, dupes = {}, 0

for path in sorted(p.replace("\\", "/") for p in glob.glob("out/*.json")):
    if path.endswith(("merged.json", "cbom.json")):
        continue
    if path not in SCANNER_FILES:
        print(f"  ignoring {path}: not a scanner output file (keep test files out of out/)")
        continue
    try:
        items = json.load(open(path, encoding="utf-8-sig"))
    except json.JSONDecodeError as e:
        errors.append(f"{path}: not valid JSON ({e}). Ask the owner to rerun their scanner.")
        continue
    if not isinstance(items, list):
        errors.append(f"{path}: must contain a list of findings, [ ... ]")
        continue
    per_file[path] = len(items)
    for i, f in enumerate(items):
        where = f"{path} item {i}"
        if set(f) != FIELDS:
            errors.append(f"{where}: missing or extra fields {sorted(set(f) ^ FIELDS)}")
            continue
        for key, ok in ALLOWED.items():
            if f[key] not in ok:
                errors.append(f"{where}: bad {key} '{f[key]}'")
        if f["key_size"] is not None and type(f["key_size"]) is not int:
            errors.append(f"{where}: key_size must be a number or null")
        if f["service"] not in services:
            errors.append(f"{where}: unknown service '{f['service']}'")
            continue
        key = (f["service"], f["algorithm"], f["key_size"], f["location"])
        if key in merged:
            dupes += 1
            if RANK[f["confidence"]] <= RANK[merged[key]["confidence"]]:
                continue
        merged[key] = {**f, **services[f["service"]]}

for name in ("source", "binary", "network"):
    if f"out/{name}.json" not in per_file:
        errors.append(f"out/{name}.json is missing. Its owner must push it.")
if errors:
    sys.exit("\n".join(errors))
json.dump(list(merged.values()), open("out/merged.json", "w"), indent=2)
print(f"OK: {len(merged)} findings written to out/merged.json")
for path, n in per_file.items():
    print(f"  {path}: {n}")
if dupes:
    print(f"  {dupes} exact duplicate(s) removed")
