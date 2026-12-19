import json, uuid
from datetime import datetime, timezone

PRIMITIVE = {"certificate": "signature", "signature": "signature", "key_exchange": "key-agree", "hash": "hash"}

def primitive(f):
    if f["algorithm"] == "ML-KEM":
        return "kem"
    if f["usage"] == "encryption":
        return {"AES": "block-cipher", "DES": "block-cipher", "RSA": "pke"}.get(f["algorithm"], "unknown")
    return PRIMITIVE[f["usage"]]

components = []
for i, f in enumerate(json.load(open("out/merged.json")), 1):
    algorithm = {"primitive": primitive(f)}
    if f["key_size"] is not None:
        algorithm["parameterSetIdentifier"] = str(f["key_size"])
    extra = ["service", "usage", "source", "confidence", "asset_tier", "data_retention_years"]
    components.append({
        "type": "cryptographic-asset",
        "bom-ref": f"crypto-{i}",
        "name": f["algorithm"],
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algorithm},
        "evidence": {"occurrences": [{"location": f["location"]}]},
        "properties": [{"name": f"cryptobom:{k}", "value": str(f[k])} for k in extra],
    })

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "version": 1,
    "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds")},
    "components": components,
}
json.dump(bom, open("out/cbom.json", "w"), indent=2)
print(f"OK: {len(components)} items written to out/cbom.json")
