package probes

import "net/http"

type localForm struct{}

func (localForm) FormValue(string) string { return "fixed" }
func ownForm() string                     { var r localForm; return r.FormValue("name") }
func incomingForm(r *http.Request) string { return r.FormValue("name") }
