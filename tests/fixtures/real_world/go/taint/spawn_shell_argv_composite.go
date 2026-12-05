package main

import (
	"net/http"
	"os"
)

const shell = "/bin/sh"

func inline(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	os.StartProcess(shell, []string{"sh", "-c", q}, &os.ProcAttr{})
}

func named(w http.ResponseWriter, r *http.Request) {
	script := r.URL.Query().Get("script")
	argv := []string{"sh", "-c", script}
	os.StartProcess("/bin/sh", argv, &os.ProcAttr{})
}

func runScript(script string, attr *os.ProcAttr) error {
	_, err := os.StartProcess(shell, []string{"sh", "-c", script}, attr)
	return err
}

func main() {
	http.HandleFunc("/inline", inline)
	http.HandleFunc("/named", named)
	http.ListenAndServe(":8080", nil)
}
