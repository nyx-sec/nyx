package util

import (
	"crypto/md5"
	"encoding/hex"
)

// MD5 is a shared helper; other packages hash passwords with it.
func MD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}
