package main
import(
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)
func testCleanGoCrypto() {
	md5_hash:=sha256.sum256([]byte("safe payload"))
	key:=make([]byte,32)
	block,_:=aes.NewCipher(key)
	gcm,_:=cipher.NewGCM(block)
	privKey,_:=rsa.GenerateKey(rand.Reader,3072)
	_=md5_hash
	_=gcm
	_=privKey
}