package main

import (
	"net"
	"net/http"
	"time"
)

func dialBackend(network, addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, addr, timeout)
}

// SAFE: the request picks the dial timeout, not the peer.
func Ping(w http.ResponseWriter, r *http.Request) {
	timeout, _ := time.ParseDuration(r.URL.Query().Get("timeout"))
	conn, err := dialBackend("tcp", "cache.internal:6379", timeout)
	if err != nil {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	conn.Close()
}
