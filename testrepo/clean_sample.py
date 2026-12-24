import hashlib

message = b"CryptoBOM-Guard security test"
digest = hashlib.sha256(message).hexdigest()

print(digest)
