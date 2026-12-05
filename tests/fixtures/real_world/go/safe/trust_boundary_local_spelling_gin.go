package local

import "net/http"

type cache struct{}

func (*cache) Set(k, v string)                  {}
func (*cache) Put(r *http.Request, k, v string) {}
func test(r *http.Request, GinSession *cache)   { GinSession.Set("theme", r.FormValue("choice")) }
