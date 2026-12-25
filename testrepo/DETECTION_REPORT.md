# CryptoBOM-Guard Detection Report (Day 11 / Day 14 Baseline)

**Pipeline Summary (merge.py -> make_cbom.py -> 
isk.py -> check_detection.py):**
- **Total Merged Findings:** 23 (source.json: 11, inary.json: 8, certificate.json: 2, 
etwork.json: 2)
- **Quantum Readiness Score:** 84/100
- **Benchmark Detection Rate:** 20/25 (80%)

| Input | What was planted | What was found | Missed or false positive |
| :--- | :--- | :--- | :--- |
| **Python (	estrepo/sample_vulnerable.py)** | WEAK-001 MD5 (line 5), WEAK-002 SHA-1 (line 6), WEAK-003 RSA-1024 (line 9), WEAK-004 DES-ECB (line 11) | **4/4 found:** MD5 128 (:5), SHA-1 160 (:6), RSA 1024 (:9), DES 56 (:11) | None (0 missed, 0 false positives) |
| **Python (	estrepo/new_weak_cases.py)** | WEAK-021 AES-ECB (line 5), WEAK-022 3DES-168 (line 6), WEAK-023 RSA-512 (line 7) | **1/3 found when scanned directly:** RSA 512 (:7); **0/3 in default out/source.json** (not yet wired into default CI scan) | **Missed:** WEAK-021 (AES-ECB) & WEAK-022 (3DES) not supported by Python AST scanner yet; WEAK-023 (RSA-512) omitted from default out/source.json |
| **Python (	estrepo/clean_cases.py)** | Clean cases (0 planted): SHA-256, AES-256-GCM, RSA-3072, md5 comment, md5_hash variable | RSA 3072 (:8) reported as Quantum-vulnerable (confidence: high); 0 findings for SHA-256, AES-GCM, comment, or variable | **0 false positives** (RSA-3072 is intentionally flagged as Quantum-vulnerable; CI gate fails only < 2048) |
| **Java (	estrepo/SampleVulnerable.java)** | WEAK-007 SHA-1 (line 5), WEAK-008 DES-56 (line 6), WEAK-009 RC4-128 (line 7) | **3/3 found:** SHA-1 160 (:5), DES 56 (:6), RC4 128 (:7) | None (0 missed, 0 false positives) |
| **Go (	estrepo/sample_vulnerable.go)** | WEAK-012 MD5 (line 14), WEAK-013 SHA-1 (line 15), WEAK-014 DES-56 (line 17), WEAK-015 RSA-1024 (line 19) | **4/4 found:** MD5 128 (:14), SHA-1 160 (:15), DES 56 (:17), RSA 1024 (:19) | None (0 missed, 0 false positives) |
| **Go (	estrepo/new_weak_cases.go)** | WEAK-024 3DES-168 (line 9), WEAK-025 RC4-128 (line 10) | **0/2 found** | **Missed:** WEAK-024 (des.NewTripleDESCipher) & WEAK-025 (crypto/rc4.NewCipher) not yet supported by Go scanner |
| **Go (	estrepo/clean_cases.go)** | Clean cases (0 planted): SHA-256, AES-256-GCM, RSA-3072, md5 comment, md5_hash variable | RSA 3072 (:14) reported as Quantum-vulnerable (confidence: high); 0 findings for SHA-256, AES-GCM, comment, or variable | **0 false positives** (RSA-3072 intentionally reported as Quantum-vulnerable) |
| **Binary Mock 1 (	estrepo/mock_legacy_auth.bin)** | WEAK-005 MD5 (EVP_md5), WEAK-010 SHA-1 (EVP_sha1), WEAK-011 RSA-1024 (RSA_public_decrypt) | **3/3 found:** MD5 128 (:EVP_md5), SHA-1 160 (:EVP_sha1), RSA 1024 (:RSA_public_decrypt) | None (0 missed, 0 false positives) |
| **Binary Mock 2 (	estrepo/mock_payment_service.bin)** | WEAK-006 AES-128-ECB (AES_128_ECB) | **1/1 found:** AES 128 (:AES_128_ECB) | None (0 missed, 0 false positives) |
| **Standalone Binary Mocks (mock_cert_bundle.bin, mock_aes_sbox.bin)** | WEAK-016 RSA-1024 OID (OID_2A864886F70D010101), WEAK-017 AES S-box (AES_SBOX_256B) | **2/2 found:** RSA 1024 (:OID_2A864886F70D010101), AES 128 (:AES_SBOX_256B) | None (0 missed, 0 false positives) |
| **Container Image (	estrepo/mock_container_image.tar)** | WEAK-018 RSA-1024 OID in layer1/layer.tar (pp/mock_cert_bundle.bin), WEAK-019 AES S-box in layer2/layer.tar (pp/mock_aes_sbox.bin) | **2/2 found:** RSA 1024 (layer1/layer.tar: app/mock_cert_bundle.bin), AES 128 (layer2/layer.tar: app/mock_aes_sbox.bin) | None (0 missed, 0 false positives) |
| **Nginx TLS Server (localhost:8443)** | WEAK-020 Weak RSA-1024 certificate key (localhost:8443) | **1/1 found** in check_detection.py (WEAK-020 RSA 1024 localhost:8443); out/network.json also captured TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (SHA-256, AES 128) and ML-KEM | None (0 missed; out/certificate.json also reports RSA 1024 on localhost:8443) |
