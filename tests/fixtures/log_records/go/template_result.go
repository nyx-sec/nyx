package audit

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/http"
	"text/template"
)

type detailText string

func (d detailText) Detail() (string, error) { return "", errors.New(string(d)) }

type detailWriter struct{}

func (detailWriter) Write(p []byte) (int, error) { return 0, errors.New(string(p)) }

func bufferTemplate(r *http.Request) {
	row := &struct{ Name string }{}
	row.Name = r.FormValue("name")
	t := template.Must(template.New("label").Parse("{{.Name}}"))
	if err := t.Execute(new(bytes.Buffer), row); err != nil {
		log.Print(err)
	}
}

func customTemplate(r *http.Request) {
	row := &struct{ Name string }{}
	row.Name = r.FormValue("name")
	t := template.Must(template.New("label").Parse("{{.Name}}"))
	if err := t.Execute(detailWriter{}, row); err != nil {
		log.Print(err) // record
	}
}

func callbackTemplate(r *http.Request) {
	row := &struct{ Name detailText }{}
	row.Name = detailText(r.FormValue("name"))
	t := template.Must(template.New("label").Parse("{{.Name.Detail}}"))
	if err := t.Execute(new(bytes.Buffer), row); err != nil {
		log.Print(err) // record
	}
}

func interfaceTemplate(w io.Writer, r *http.Request) {
	row := &struct{ Name string }{}
	row.Name = r.FormValue("name")
	t := template.Must(template.New("label").Parse("{{.Name}}"))
	if err := t.Execute(w, row); err != nil {
		log.Print(err) // record
	}
}

func inlineBufferTemplate(r *http.Request) {
	row := &struct{ Name string }{}
	row.Name = r.FormValue("name")
	if err := template.Must(template.New("label").Parse("{{.Name}}")).ExecuteTemplate(new(bytes.Buffer), "label", row); err != nil {
		log.Print(err)
	}
}

func inlineCustomWriter(r *http.Request) {
	row := &struct{ Name string }{}
	row.Name = r.FormValue("name")
	if err := template.Must(template.New("label").Parse("{{.Name}}")).ExecuteTemplate(detailWriter{}, "label", row); err != nil {
		log.Print(err) // record
	}
}
