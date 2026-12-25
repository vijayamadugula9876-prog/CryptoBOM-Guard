
import hashlib
from Crypto.Cipher import DES
from Crypto.PublicKey import RSA


def legacy_hash(password: str) -> str:
    md5_digest = hashlib.md5(password.encode()).hexdigest()
    sha1_digest = hashlib.sha1(password.encode()).hexdigest()
    return f"{md5_digest}:{sha1_digest}"


def generate_weak_keys():
    rsa_key = RSA.generate(1024)
    des_key = b"8bytekey"
    cipher = DES.new(des_key, DES.MODE_ECB)
    return rsa_key, cipher
