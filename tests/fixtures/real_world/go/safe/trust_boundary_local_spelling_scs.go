package local

import "net/http"

type cache struct{}

func (*cache) Set(k, v string)                  {}
func (*cache) Put(r *http.Request, k, v string) {}
func test(r *http.Request, ScsSessionManager *cache) {
	ScsSessionManager.Put(r, "theme", r.FormValue("choice"))
}
