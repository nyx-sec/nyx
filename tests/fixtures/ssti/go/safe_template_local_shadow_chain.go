// Safe: inside NoteHandler `template` is a local note store that shadows
// the text/template import, so its New(..).Funcs(..).Parse(text) chain
// stores a string and compiles nothing.

package ssti

import (
	"net/http"
	"text/template"
)

var notePage = template.Must(template.New("note").Parse("<pre>{{.}}</pre>"))

type noteStore struct{ text string }

func (n *noteStore) New(name string) *noteStore           { return n }
func (n *noteStore) Funcs(m map[string]any) *noteStore    { return n }
func (n *noteStore) Parse(text string) (*noteStore, error) { n.text = text; return n, nil }

func NoteHandler(w http.ResponseWriter, r *http.Request) {
	template := &noteStore{}
	template.New("n").Funcs(nil).Parse(r.FormValue("note"))
	notePage.Execute(w, template.text)
}
