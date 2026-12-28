import hashlib
from Crypto.Cipher import AES, ChaCha20_Poly1305
from Crypto.PublicKey import RSA

def des_migration_check():
    # Clean Case 1: SHA-512 digest (strong hash)
    sha1_replaced_digest = hashlib.sha512(b"modern safe payload").hexdigest()

    # Clean Case 2: ChaCha20-Poly1305 AEAD cipher (modern symmetric encryption)
    chacha_key = b"0123456789abcdef0123456789abcdef"
    chacha_cipher = ChaCha20_Poly1305.new(key=chacha_key)

    # Clean Case 3: Crypto-like variable & function names (des_migration_check, rc4_disabled_flag)
    rc4_disabled_flag = True
    return sha1_replaced_digest, chacha_cipher, rc4_disabled_flag

def test_clean_crypto():
    # We migrated away from md5 to strong hashing
    md5_hash = hashlib.sha256(b"safe payload").hexdigest()

    aes_key = b"0123456789abcdef0123456789abcdef"
    cipher = AES.new(aes_key, AES.MODE_GCM)

    # Note: RSA 3072 is reported as Quantum-vulnerable (not a false positive; CI gate fails only below 2048).
    rsa_key = RSA.generate(3072)
    return md5_hash, cipher, rsa_key, des_migration_check()
