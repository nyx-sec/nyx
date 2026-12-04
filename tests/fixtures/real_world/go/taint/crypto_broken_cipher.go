package main

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"

	legacy "golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/tea"
	"golang.org/x/crypto/xtea"
)

var streamKey = []byte("0123456789abcdef")

func desBlock() (cipher.Block, error) {
	return des.NewCipher([]byte("8bytekey"))
}

func rc4Stream() (*rc4.Cipher, error) {
	return rc4.NewCipher(streamKey)
}

func blowfishBlock(key []byte) (cipher.Block, error) {
	return legacy.NewSaltedCipher(key, []byte("salt"))
}

func teaBlock(key []byte) (cipher.Block, error) {
	return tea.NewCipherWithRounds(key, 32)
}

func must(b cipher.Block, err error) cipher.Block {
	if err != nil {
		panic(err)
	}
	return b
}

func pair(key []byte) (cipher.Block, cipher.Block) {
	return must(cast5.NewCipher(key)),
		must(xtea.NewCipher(key))
}
