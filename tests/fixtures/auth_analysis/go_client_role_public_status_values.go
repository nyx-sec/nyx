package api

import "net/http"

func renderPublicCards(w http.ResponseWriter, count int) { w.WriteHeader(http.StatusOK) }

func PublicCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Catalog-Role") != "admin" {
		renderPublicCards(w, 403)
		_ = func() { w.WriteHeader(http.StatusForbidden) }
		return
	}
	renderPublicCards(w, 404)
}

func PrivateCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Catalog-Role") != "admin" {
		const blocked = 403
		w.WriteHeader(blocked)
		return
	}
	renderPublicCards(w, 404)
}
