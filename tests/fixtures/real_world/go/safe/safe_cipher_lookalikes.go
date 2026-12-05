package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"

	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/chacha20poly1305"

	"example.com/app/internal/rc4"
)

type blockFactory interface {
	NewCipher(key []byte) (cipher.Block, error)
}

type keyring struct{ des blockFactory }

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func xchacha(key []byte) (cipher.AEAD, error) {
	return chacha20poly1305.NewX(key)
}

func viaParameter(des blockFactory, key []byte) (cipher.Block, error) {
	return des.NewCipher(key)
}

func viaField(k keyring, key []byte) (cipher.Block, error) {
	return k.des.NewCipher(key)
}

func viaLocal(f blockFactory, key []byte) (cipher.Block, error) {
	des := f
	return des.NewCipher(key)
}

func projectPackage(key []byte) error {
	_, err := rc4.NewCipher(key)
	return err
}

func blockSize() int { return des.BlockSize }

// bcryptSetup is the eksblowfish key schedule of bcrypt, a password hash.
func bcryptSetup(password, salt []byte, cost uint) (*blowfish.Cipher, error) {
	c, err := blowfish.NewSaltedCipher(password, salt)
	if err != nil {
		return nil, err
	}
	for i := 0; i < 1<<cost; i++ {
		blowfish.ExpandKey(password, c)
		blowfish.ExpandKey(salt, c)
	}
	return c, nil
}
