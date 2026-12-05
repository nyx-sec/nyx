package probes

import sess "github.com/gorilla/sessions"

var browserStore = sess.NewCookieStore([]byte("demo-test-only"))
var catalog = localStore{}
