from Crypto.PublicKey import RSA

KEY_SIZE = 4096
keysize = 1024

key1 = RSA.generate(2048)
key2 = RSA.generate(bits=3072)
key3 = RSA.generate(keysize=1024)
key4 = RSA.generate(KEY_SIZE)
