package sample

import (
    "net/http"
    "os"
    "text/template"
)

func contents(b []byte, _ error) string { return string(b) }
func preview(_ any, _ any) {}

func material(r *http.Request) {
    preview(template.Must(template.ParseFiles(r.FormValue("layout"))), contents(os.ReadFile(r.FormValue("notes"))))
}

func one(r *http.Request) {
    preview(template.Must(template.ParseFiles(r.FormValue("layout"))), contents(os.ReadFile("notes.txt")))
}

func sibling(r *http.Request) {
    preview(template.Must(template.ParseFiles("layout.tmpl")), contents(os.ReadFile(r.FormValue("notes"))))
}

func independent(r *http.Request) {
    preview(template.Must(template.ParseFiles(r.FormValue("layout"))), template.Must(template.New("card").Parse(r.FormValue("text"))))
}
