package main

import (
    "crypto/md5"
    "crypto/sha1"
    "crypto/des"
    "crypto/rand"
    "crypto/rsa"
)

func main() {
    data := []byte("test data")

    md5.Sum(data)
    sha1.Sum(data)

    des.NewCipher([]byte("12345678"))

    rsa.GenerateKey(rand.Reader, 1024)
}
