import json, os

# What is wrong with each algorithm?
BROKEN = {"MD5", "SHA-1", "DES", "3DES", "RC4"}
QUANTUM = {"RSA", "ECDH", "ECDSA", "DH", "DSA", "ECC"}
SAFE = {"SHA-256", "SHA-384", "SHA-512", "ML-KEM", "ML-DSA"}

POINTS = {"Broken now": 3, "Quantum-vulnerable": 2, "Needs review": 1, "Acceptable": 0}
HNDL_USES = {"key_exchange", "encryption", "certificate"}


def classify(f):
    algo = f["algorithm"].upper().replace("SHA1", "SHA-1")
    size = f["key_size"]
    if algo in BROKEN:
        return "Broken now", f"{algo} is broken by ordinary computers"
    if algo == "RSA" and size is not None and size < 2048:
        return "Broken now", f"RSA-{size} is too short, and RSA is quantum-vulnerable"
    if algo in QUANTUM:
        return "Quantum-vulnerable", f"{algo} can be broken by a future quantum computer"
    if algo == "AES":
        if size is None:
            return "Needs review", "AES key size unknown (AES-256 is safe)"
        if size < 128:
            return "Broken now", f"AES-{size} is too short"
        return "Acceptable", f"AES-{size} is considered safe"
    if algo in SAFE:
        return "Acceptable", f"{algo} is considered safe"
    return "Needs review", f"{algo} is not in our rules yet"


def retention_weight(years):
    return 1 if years < 2 else 2 if years <= 5 else 3


def tier_weight(tier):
    return {0: 3, 1: 2}.get(tier, 1)


results = []
for n, f in enumerate(json.load(open("out/merged.json")), 1):
    status, why = classify(f)
    hndl = status in ("Quantum-vulnerable", "Broken now") and \
        f["algorithm"].upper() in QUANTUM and f["usage"] in HNDL_USES
    raw = POINTS[status] * tier_weight(f["asset_tier"]) * retention_weight(f["data_retention_years"])
    results.append({**f, "ref": f"crypto-{n}", "status": status, "reason": why,
                    "harvest_now_decrypt_later": hndl,
                    "risk_score": round(raw * 100 / 27)})

results.sort(key=lambda r: -r["risk_score"])
readiness = round(100 - sum(r["risk_score"] for r in results) / len(results)) if results else 100
counts = {s: sum(r["status"] == s for r in results) for s in POINTS}

# Copy the risk labels into the CBOM (make_cbom.py must have run first)
if os.path.exists("out/cbom.json"):
    cbom = json.load(open("out/cbom.json"))
    by_ref = {r["ref"]: r for r in results}
    for comp in cbom["components"]:
        r = by_ref.get(comp["bom-ref"])
        if r:
            comp["properties"] = [p for p in comp["properties"] if not p["name"].startswith("cryptobom:risk")] + [
                {"name": "cryptobom:risk_status", "value": r["status"]},
                {"name": "cryptobom:risk_score", "value": str(r["risk_score"])},
                {"name": "cryptobom:risk_hndl", "value": str(r["harvest_now_decrypt_later"]).lower()},
                {"name": "cryptobom:risk_reason", "value": r["reason"]},
            ]
    cbom["metadata"]["properties"] = [{"name": "cryptobom:quantum_readiness_score", "value": str(readiness)}]
    json.dump(cbom, open("out/cbom.json", "w"), indent=2)

os.makedirs("report", exist_ok=True)
report = {"quantum_readiness_score": readiness, "counts": counts, "findings": results}
json.dump(report, open("report/risk.json", "w"), indent=2)
# The dashboard page reads this file (a browser cannot fetch .json from a double-clicked page)
open("report/risk.js", "w").write("window.RISK = " + json.dumps(report) + ";\n")

print(f"Quantum readiness score: {readiness}/100")
for r in results:
    mark = "  [HNDL]" if r["harvest_now_decrypt_later"] else ""
    print(f'{r["risk_score"]:>3}  {r["status"]:<19} {r["service"]:<16} {r["algorithm"]} {r["key_size"] or ""} {r["location"]}{mark}')
