
package main

import (
    "crypto/rand"
    "crypto/rsa"
)

const KEY_SIZE = 4096

func main() {
    rsa.GenerateKey(rand.Reader, 1024)
    rsa.GenerateKey(rand.Reader, 2048)

    keySize := 3072
    rsa.GenerateKey(rand.Reader, keySize)

    rsa.GenerateKey(rand.Reader, KEY_SIZE)
}
