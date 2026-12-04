package main

import (
	"net/http"
	"os/exec"
)

func viaPointer(w http.ResponseWriter, r *http.Request) {
	cmd := "date"
	p := &cmd
	*p = r.URL.Query().Get("cmd")
	out, _ := exec.Command(cmd).Output()
	w.Write(out)
}

func viaClosure(w http.ResponseWriter, r *http.Request) {
	cmd := "date"
	pick := func() { cmd = r.URL.Query().Get("cmd") }
	pick()
	out, _ := exec.Command(cmd).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/pointer", viaPointer)
	http.HandleFunc("/closure", viaClosure)
	http.ListenAndServe(":8080", nil)
}
