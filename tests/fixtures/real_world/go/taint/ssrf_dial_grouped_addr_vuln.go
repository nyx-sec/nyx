package main

import (
	"net"
	"net/http"
	"time"
)

func dialBackend(network, addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout(network, addr, timeout)
}

// VULNERABLE: the request picks the address that is dialled.
func Ping(w http.ResponseWriter, r *http.Request) {
	conn, err := dialBackend("tcp", r.URL.Query().Get("addr"), time.Second)
	if err != nil {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	conn.Close()
}
