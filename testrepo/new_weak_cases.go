package main

import (
    "crypto/des"
    "crypto/rc4"
)

func testNewGoWeakCases() {
    des.NewTripleDESCipher([]byte("123456789012345678901234"))
    rc4.NewCipher([]byte("secretkey"))
}
