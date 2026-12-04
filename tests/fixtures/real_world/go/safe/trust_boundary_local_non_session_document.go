package example

import "net/http"

type localDocument struct{ Values map[string]string }
type directory struct{}

func (*directory) Get(r *http.Request, name string) (*localDocument, error) {
	return &localDocument{Values: map[string]string{}}, nil
}
func save(r *http.Request, pages *directory) {
	doc, err := pages.Get(r, "local")
	if err != nil {
		return
	}
	doc.Values["theme"] = r.FormValue("theme")
}
