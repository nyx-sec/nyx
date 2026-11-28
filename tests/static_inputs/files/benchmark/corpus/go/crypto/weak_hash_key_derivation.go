package store

import (
	"crypto/aes"
	"crypto/md5"
)

var SecretKey = "change-me"

// MD5 turns the site secret into the AES key that protects stored data.
func encryptionKey() []byte {
	k := md5.Sum([]byte(SecretKey))
	return k[:]
}

func newBlock() error {
	_, err := aes.NewCipher(encryptionKey())
	return err
}
