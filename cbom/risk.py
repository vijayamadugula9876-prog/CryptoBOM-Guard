import json, os
from datetime import datetime

# What is wrong with each algorithm?
BROKEN = {"MD5", "SHA-1", "DES", "3DES", "RC4"}
QUANTUM = {"RSA", "ECDH", "ECDSA", "DH", "DSA", "ECC"}
SAFE = {"SHA-256", "SHA-384", "SHA-512", "ML-KEM", "ML-DSA"}

POINTS = {"Broken now": 3, "Quantum-vulnerable": 2, "Needs review": 1, "Acceptable": 0}
HNDL_USES = {"key_exchange", "encryption", "certificate"}
MAX_RAW = 27  # 3 points x tier weight 3 x retention weight 3


def classify(f):
    algo = f["algorithm"].upper().replace("SHA1", "SHA-1")
    size = f["key_size"]
    if algo in BROKEN:
        return "Broken now", f"{algo} is broken by ordinary computers"
    if algo == "RSA" and size is not None and size < 2048:
        return "Broken now", f"RSA-{size} is too short, and RSA is quantum-vulnerable"
    if algo in QUANTUM:
        return "Quantum-vulnerable", f"{algo} can be broken by a future quantum computer"
    if algo == "AES-ECB":
        return "Needs review", "AES-ECB shows patterns in the data; use GCM mode instead"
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
    pts = POINTS[status]
    tw = tier_weight(f["asset_tier"])
    rw = retention_weight(f["data_retention_years"])
    raw = pts * tw * rw
    score = round(raw * 100 / MAX_RAW)
    years = f["data_retention_years"]
    formula = (f"{pts} points ({status}) x {tw} (tier {f['asset_tier']}) x {rw} "
               f"(data kept {years} year{'s' if years != 1 else ''}) = {raw} of {MAX_RAW}, so the score is {score}")
    results.append({**f, "ref": f"crypto-{n}", "status": status, "reason": why,
                    "harvest_now_decrypt_later": hndl,
                    "points": pts, "tier_weight": tw, "retention_weight": rw,
                    "score_formula": formula, "risk_score": score})

# Highest risk first. On a tie, Harvest Now Decrypt Later findings come first.
results.sort(key=lambda r: (-r["risk_score"], not r["harvest_now_decrypt_later"], r["service"], r["location"]))
readiness = round(100 - sum(r["risk_score"] for r in results) / len(results)) if results else 100
counts = {s: sum(r["status"] == s for r in results) for s in POINTS}
summary = {"scanned_at": datetime.now().astimezone().isoformat(timespec="seconds"),
           "quantum_readiness_score": readiness, "counts": counts, "findings": results}

os.makedirs("report", exist_ok=True)
json.dump(summary, open("report/risk.json", "w"), indent=2)
# The dashboard reads this file, so it also works when opened by double-clicking.
open("report/risk.js", "w").write("window.RISK = " + json.dumps(summary, indent=2) + ";\n")

# Write the labels into the CBOM too, so the CBOM carries the risk.
if os.path.exists("out/cbom.json"):
    cbom = json.load(open("out/cbom.json"))
    by_ref = {r["ref"]: r for r in results}
    for c in cbom.get("components", []):
        r = by_ref.get(c.get("bom-ref"))
        if not r:
            continue
        props = [p for p in c.get("properties", []) if not p["name"].startswith("cryptobom:risk")]
        props += [
            {"name": "cryptobom:risk_status", "value": r["status"]},
            {"name": "cryptobom:risk_score", "value": str(r["risk_score"])},
            {"name": "cryptobom:risk_hndl", "value": str(r["harvest_now_decrypt_later"])},
            {"name": "cryptobom:risk_reason", "value": r["reason"]},
        ]
        c["properties"] = props
    meta = cbom.setdefault("metadata", {})
    mprops = [p for p in meta.get("properties", []) if p["name"] != "cryptobom:quantum_readiness_score"]
    mprops.append({"name": "cryptobom:quantum_readiness_score", "value": str(readiness)})
    meta["properties"] = mprops
    json.dump(cbom, open("out/cbom.json", "w"), indent=2)

print(f"Quantum readiness score: {readiness}/100")
for r in results:
    mark = "  [HNDL]" if r["harvest_now_decrypt_later"] else ""
    print(f'{r["risk_score"]:>3}  {r["status"]:<19} {r["service"]:<16} {r["algorithm"]} {r["key_size"] or ""} {r["location"]}{mark}')