# CryptoBOM-Guard Detection Report (Day 14 Final Baseline)

**Pipeline Summary (`merge.py` -> `cbom/make_cbom.py` -> `cbom/risk.py` -> `testrepo/check_detection.py`):**
- **Total Merged Findings:** 28 (`source.json`: 16, `binary.json`: 8, `certificate.json`: 2, `network.json`: 2)
- **Quantum Readiness Score:** `83/100`
- **Benchmark Detection Rate:** `25/25 (100%)`

| Input | What was planted | What was found | Missed or false positive |
| :--- | :--- | :--- | :--- |
| **Python (`testrepo/sample_vulnerable.py`)** | `WEAK-001` MD5 (line 5), `WEAK-002` SHA-1 (line 6), `WEAK-003` RSA-1024 (line 9), `WEAK-004` DES-ECB (line 11) | **4/4 found:** MD5 128 (`:5`), SHA-1 160 (`:6`), RSA 1024 (`:9`), DES 56 (`:11`) | None (0 missed, 0 false positives) |
| **Python (`testrepo/new_weak_cases.py`)** | `WEAK-021` AES-ECB (line 5), `WEAK-022` 3DES-168 (line 6), `WEAK-023` RSA-512 (line 7) | **3/3 found:** AES-ECB (`:5`), 3DES 168 (`:6`), RSA 512 (`:7`) | None (0 missed, 0 false positives) |
| **Python (`testrepo/clean_cases.py`)** | Clean cases (0 planted): SHA-256, SHA-512 (`sha1_replaced_digest`), AES-256-GCM, ChaCha20-Poly1305, RSA-3072, `md5` comment, `md5_hash` variable, `des_migration_check()` & `rc4_disabled_flag` | RSA 3072 (`:25`) reported as `Quantum-vulnerable` (confidence: high); 0 findings for SHA-256, SHA-512, AES-GCM, ChaCha20-Poly1305, comments, or crypto-like variable/function names | **0 false positives** (all 3 new clean cases gave 0 false alarms; RSA-3072 is intentionally reported as `Quantum-vulnerable`) |
| **Java (`testrepo/SampleVulnerable.java`)** | `WEAK-007` SHA-1 (line 5), `WEAK-008` DES-56 (line 6), `WEAK-009` RC4-128 (line 7) | **3/3 found:** SHA-1 160 (`:5`), DES 56 (`:6`), RC4 128 (`:7`) | None (0 missed, 0 false positives) |
| **Go (`testrepo/sample_vulnerable.go`)** | `WEAK-012` MD5 (line 14), `WEAK-013` SHA-1 (line 15), `WEAK-014` DES-56 (line 17), `WEAK-015` RSA-1024 (line 19) | **4/4 found:** MD5 128 (`:14`), SHA-1 160 (`:15`), DES 56 (`:17`), RSA 1024 (`:19`) | None (0 missed, 0 false positives) |
| **Go (`testrepo/new_weak_cases.go`)** | `WEAK-024` 3DES-168 (line 9), `WEAK-025` RC4-128 (line 10) | **2/2 found:** 3DES 168 (`:9`), RC4 128 (`:10`) | None (0 missed, 0 false positives) |
| **Go (`testrepo/clean_cases.go`)** | Clean cases (0 planted): SHA-256, SHA-512 (`sha1_replaced_digest`), AES-256-GCM, RSA-3072, `md5` comment, `md5_hash` variable, `desMigrationCheck()` & `rc4DisabledFlag` | RSA 3072 (`:29`) reported as `Quantum-vulnerable` (confidence: high); 0 findings for SHA-256, SHA-512, AES-GCM, comments, or crypto-like variable/function names | **0 false positives** (all new clean cases gave 0 false alarms; RSA-3072 is intentionally reported as `Quantum-vulnerable`) |
| **Binary Mock 1 (`testrepo/mock_legacy_auth.bin`)** | `WEAK-005` MD5 (`EVP_md5`), `WEAK-010` SHA-1 (`EVP_sha1`), `WEAK-011` RSA-1024 (`RSA_public_decrypt`) | **3/3 found:** MD5 128 (`:EVP_md5`), SHA-1 160 (`:EVP_sha1`), RSA 1024 (`:RSA_public_decrypt`) | None (0 missed, 0 false positives) |
| **Binary Mock 2 (`testrepo/mock_payment_service.bin`)** | `WEAK-006` AES-128-ECB (`AES_128_ECB`) | **1/1 found:** AES 128 (`:AES_128_ECB`) | None (0 missed, 0 false positives) |
| **Standalone Binary Mocks (`testrepo/mock_cert_bundle.bin`, `testrepo/mock_aes_sbox.bin`)** | `WEAK-016` RSA-1024 OID (`OID_2A864886F70D010101`), `WEAK-017` AES S-box (`AES_SBOX_256B`) | **2/2 found:** RSA 1024 (`:OID_2A864886F70D010101`), AES 128 (`:AES_SBOX_256B`) | None (0 missed, 0 false positives) |
| **Container Image (`testrepo/mock_container_image.tar`)** | `WEAK-018` RSA-1024 OID in `layer1/layer.tar` (`app/mock_cert_bundle.bin`), `WEAK-019` AES S-box in `layer2/layer.tar` (`app/mock_aes_sbox.bin`) | **2/2 found:** RSA 1024 (`layer1/layer.tar: app/mock_cert_bundle.bin`), AES 128 (`layer2/layer.tar: app/mock_aes_sbox.bin`) | None (0 missed, 0 false positives) |
| **Nginx TLS Server (`localhost:8443`)** | `WEAK-020` Weak RSA-1024 certificate key (`localhost:8443`) | **1/1 found** in `testrepo/check_detection.py` (`WEAK-020 RSA 1024 localhost:8443`); `out/certificate.json` reports `RSA 1024`; `out/network.json` captures `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and `ML-KEM` | None (0 missed, 0 false positives) |

## Limits

Our scanners provide strong static, binary, container-layer, and TLS visibility across known patterns, but have the following boundaries:

1. **Dynamic or Variable-Constructed Algorithms:** If an algorithm name, cipher mode, or key size is built dynamically at runtime from variables, config files, or environment strings (rather than literal AST tokens), static source scanners will not resolve it.
2. **Unsupported Programming Languages:** AST source scanning currently covers **Python, Java, Go, and JavaScript**; cryptographic calls written in C/C++, Rust, TypeScript, C#, or other languages are not parsed at the source level.
3. **Encrypted, Packed, or Obfuscated Binaries:** `binary_scanner.py` matches raw byte signatures, symbol strings, ASN.1 DER OIDs, and lookup tables (such as the AES S-box). Binaries compressed with packers (e.g., UPX), encrypted, or stripped with custom/obfuscated crypto implementations will hide those signatures.
4. **TLS & Network Scans Limited to Configured Endpoints/Ports:** The TLS and certificate scanners only probe explicitly configured hosts and ports (such as `localhost:8443`). Internal services running TLS on non-scanned ports, non-HTTPS protocols (e.g., mTLS gRPC, SMTPS, LDAPS, or database TLS), or ephemeral endpoints are not discovered automatically.
5. **Runtime Key Exchange & Policy Context:** Static code and binary checks detect cryptographic primitives in place, but cannot observe runtime negotiation fallbacks, hardware HSM enforcement, or actual data sensitivity/lifetime without live traffic and architecture context.
## How to Run the Detection Check (Beginner's One-Page Guide)

This guide explains how anyone new to *CryptoBOM-Guard* can run the full cryptographic detection benchmark from scratch and verify the *25/25 (100%)* detection score.

### 1. What This Project Does
*CryptoBOM-Guard* scans software across four layers—*source code* (Python, Java, Go), *compiled binaries* (.bin), *container images* (.tar), and *live TLS endpoints*—and compares the results against a ground-truth list of intentionally planted cryptographic weaknesses (testrepo/planted_weaknesses.json).

### 2. Prerequisites
- *Python 3.10+* installed (python --version)
- *Git* installed (git --version)
- (Optional, only if re-running live TLS scans) Docker or local Nginx configured on localhost:8443

### 3. Clone & Install Dependencies
bash
git clone https://github.com
cd CryptoBOM-Guard
pip install -r requirements.txt
pip install tree-sitter tree-sitter-python tree-sitter-go


### 4. Step-by-Step Execution

#### Step A: Scan Compiled Binaries & Container Layers
Scans all .bin mock fixtures and unpacks the multi-layer container archive (testrepo/mock_container_image.tar) into out/binary.json:
bash
python binary_scanner.py


#### Step B: Run Source Code Scanners (Optional — Pre-generated in out/source.json)
To verify individual vulnerable or clean test files directly:
bash
python source-scanner/parser.py --input testrepo/sample_vulnerable.py --service auth-service --output out/sample_py.json
python source-scanner/go_scanner.py --input testrepo/sample_vulnerable.go --service auth-service --output out/sample_go.json
python source-scanner/javascript_scanner.py --input testrepo/lakshmi_javascript_md5_test.js --service auth-service --output out/sample_js.json


#### Step C: Merge Scanner Outputs, Generate CBOM & Compute Risk Score
Combines out/source.json, out/binary.json, out/certificate.json, and out/network.json into a unified Cryptographic Bill of Materials (out/cbom.json) and calculates the Quantum Readiness Score (report/risk.json):
bash
python merge.py
python cbom/make_cbom.py
python cbom/risk.py


#### Step D: Validate Against Ground Truth (check_detection.py)
Compares the merged findings against all 25 planted weaknesses (WEAK-001 through WEAK-025) in testrepo/planted_weaknesses.json:
bash
python testrepo/check_detection.py


### 5. Expected Output
When everything runs properly, testrepo/check_detection.py prints:
- source_code: 11/11 found
- compiled_binary: 8/8 found
- tls: 1/1 found
- code: 5/5 found
- *Detection: 25/25 (100%)*
- *Total Merged Findings:* 28 | *Quantum Readiness Score:* 83/100 | *False Positives on Clean Files:* 0

### 6. Troubleshooting Quick Tips
- *ModuleNotFoundError: No module named 'tree_sitter_python'*: Run pip install tree-sitter tree-sitter-python tree-sitter-go.
- *Running from wrong folder*: Always run all commands from the root CryptoBOM-Guard/ directory so relative paths (testrepo/..., out/...) resolve properly.
### 7. Fresh-Clone Verification Notes (Tested on Clean main Clone)
When running the full pipeline on a brand-new clone of main (git clone --branch main https://github.com), all steps succeeded out of the box (28 merged findings, Quantum Readiness Score 83/100, Detection: 25/25 (100%)). Three points that can confuse first-time users were clarified:
1. *No Docker/Nginx needed for the benchmark check:* out/certificate.json, out/network.json, and out/source.json are already pre-generated in main, so python binary_scanner.py followed by merge.py, cbom/make_cbom.py, cbom/risk.py, and testrepo/check_detection.py works immediately without starting local TLS servers.
2. *Step B writes to separate test files (out/sample_py.json):* Running Step B does not overwrite out/source.json unless --output out/source.json is explicitly specified.
3. *Verify the full repository URL & branch:* Ensure the full .git URL is copied when cloning and that you are inside the root CryptoBOM-Guard/ folder before executing any Python commands.
4. **Pulling updates after running the pipeline (`git pull` conflict on generated outputs):** Running `cbom/make_cbom.py` and `cbom/risk.py` modifies tracked output files (`out/cbom.json`, `report/risk.js`, `report/risk.json`). Before pulling new changes from `main`, reset those generated files with `git checkout -- out/cbom.json report/risk.js report/risk.json` so `git pull` does not abort.
5. **Optional `tree-sitter` dependencies:** `requirements.txt` does not include `tree-sitter`, `tree-sitter-python`, or `tree-sitter-go`; they are only needed if running `source-scanner/parser.py` or `source-scanner/go_scanner.py` manually (Step B).
