package main

import (
	"net"
	"net/http"
)

type addrDialer interface {
	Dial(addr string) (net.Conn, error)
}

// A field named net is not the net package: its Dial takes only the address.
type Proxy struct {
	net addrDialer
}

// VULNERABLE: the form value picks the peer the proxy connects to.
func (p *Proxy) Connect(w http.ResponseWriter, r *http.Request) {
	conn, err := p.net.Dial(r.FormValue("addr"))
	if err != nil {
		http.Error(w, "dial failed", http.StatusBadGateway)
		return
	}
	conn.Close()
}
