package main

import (
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

var backends = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}

func pickBackend() string {
	return backends[rand.Intn(len(backends))]
}

func retryWithJitter(attempt int) {
	jitter := time.Duration(rand.Intn(250)) * time.Millisecond
	time.Sleep(time.Duration(attempt)*time.Second + jitter)
}

func inExperiment() bool {
	return rand.Float64() < 0.1
}

func cacheHeaders(w http.ResponseWriter) {
	ttl := 300 + rand.Intn(60)
	w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", ttl))
	requestID := fmt.Sprintf("%x", rand.Int63())
	w.Header().Set("X-Request-ID", requestID)
}

func shuffleProducts(items []string) []string {
	rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
	return items
}

func sessionToken() string {
	b := make([]byte, 32)
	if _, err := crand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func samplePage() {
	offset := rand.Intn(5)
	db.Query("SELECT id, name FROM products LIMIT 10 OFFSET ?", offset)
	tokenCount := rand.Intn(3)
	fmt.Println(tokenCount)
}
