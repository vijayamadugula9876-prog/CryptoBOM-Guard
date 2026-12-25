package main

import (
    "crypto/sha256"
    "fmt"
)

func main() {
    data := []byte("CryptoBOM-Guard")
    result := sha256.Sum256(data)
    fmt.Printf("%x\n", result)
}
