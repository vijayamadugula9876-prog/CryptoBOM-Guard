
import hashlib
from hashlib import md5
from Crypto.PublicKey import RSA

# Weak MD5 patterns

h = hashlib
h.md5()

md5(b"test")

hashlib.new("md5")

# Weak RSA key generation

RSA.generate(bits=1024)
