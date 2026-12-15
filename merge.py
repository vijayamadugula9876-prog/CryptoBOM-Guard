import json, glob, sys

FIELDS = {"service", "algorithm", "key_size", "usage", "source", "location", "confidence"}
ALLOWED = {
    "usage": {"certificate", "key_exchange", "signature", "encryption", "hash"},
    "source": {"code", "binary", "tls"},
    "confidence": {"high", "medium", "low"},
}

services = json.load(open("contract/services.json"))
merged, errors = {}, []

for path in sorted(glob.glob("out/*.json")):
    if path.endswith(("merged.json", "cbom.json")):
        continue
    for i, f in enumerate(json.load(open(path))):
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
        merged[key] = {**f, **services[f["service"]]}

if errors:
    sys.exit("\n".join(errors))
json.dump(list(merged.values()), open("out/merged.json", "w"), indent=2)
print(f"OK: {len(merged)} findings written to out/merged.json")
