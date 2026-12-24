import hashlib
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
def test_clean_crypto():
    md5_hash = hashlib.sha256(b"safe payload").hexdigest()
    aes_key = b"0123456789abcdef0123456789abcdef"
    cipher = AES.new(aes_key,AES.MODE_GCM)
    # Note: RSA 3072 is reported as Quantum-vulnerable (not a false positive; CI gate fails only below 2048).
    rsa_key = RSA.generate(3072)
    return md5_hash, cipher, rsa_key