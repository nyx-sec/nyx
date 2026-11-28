package web

import (
	"crypto/md5"
	"encoding/hex"
	"net/http"
)

// MD5 of the content is only the HTTP cache validator.
func ServeContent(w http.ResponseWriter, content []byte) {
	h := md5.New()
	h.Write(content)
	w.Header().Set("ETag", hex.EncodeToString(h.Sum(nil)))
	w.Write(content)
}
