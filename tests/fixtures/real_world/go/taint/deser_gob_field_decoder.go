package main

import (
	"encoding/gob"
	"net"
)

type peer struct {
	dec *gob.Decoder
}

// The decoder kept in a struct field decodes each message into interface{},
// so the stream names the registered type that is created.
func (p *peer) serve(c net.Conn) {
	p.dec = gob.NewDecoder(c)
	for {
		var msg interface{}
		if err := p.dec.Decode(&msg); err != nil {
			return
		}
	}
}
