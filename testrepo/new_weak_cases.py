from Crypto.Cipher import AES, DES3
from Crypto.PublicKey import RSA

def test_new_weak_cases():
    aes_ecb = AES.new(b'0123456789abcdef', AES.MODE_ECB)
    triple_des = DES3.new(b'0123456789abcdef01234567', DES3.MODE_ECB)
    rsa_512 = RSA.generate(512)
    return aes_ecb, triple_des, rsa_512
