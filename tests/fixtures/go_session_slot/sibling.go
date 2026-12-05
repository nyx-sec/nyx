package probes

import "net/http"

func cross(r *http.Request) {
	k := r.Header.Get("slot")
	s, _ := browserStore.Get(r, "s")
	s.Values[k] = "value" // request-selected key
	doc, _ := catalog.Get(r, "s")
	doc.Values[k] = "value"
	{
		browserStore := localStore{}
		view, _ := browserStore.Get(r, "s")
		view.Values[k] = "value"
	}
}
