// Safe: inside DraftHandler `tpl` is a local draft store that shadows the
// html/template import of the same name, so its New(..).Parse(text) stores a
// string and compiles no template.

package ssti

import (
	"net/http"
	tpl "html/template"
)

var draftPage = tpl.Must(tpl.New("draft").Parse("<pre>{{.}}</pre>"))

type drafts struct{ body string }

func (d *drafts) New(name string) *drafts { return d }

func (d *drafts) Parse(text string) (*drafts, error) {
	d.body = text
	return d, nil
}

func DraftHandler(w http.ResponseWriter, r *http.Request) {
	tpl := &drafts{}
	tpl.New("draft").Parse(r.FormValue("body"))
	draftPage.Execute(w, tpl.body)
}
