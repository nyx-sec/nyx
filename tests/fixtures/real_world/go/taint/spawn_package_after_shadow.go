package main

import (
	"net/http"
	"os"
	"syscall"
)

type runner struct{}

func (runner) StartProcess(name string, argv []string) error { return nil }

func shadowed(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	var os runner
	os.StartProcess(q, nil)
}

func start(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	if q == "" {
		os := runner{}
		os.StartProcess("noop", nil)
		return
	}
	os.StartProcess(q, []string{q}, &os.ProcAttr{})
}

func replace(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	syscall.Exec(q, []string{q}, nil)
}

func main() {
	http.HandleFunc("/shadowed", shadowed)
	http.HandleFunc("/start", start)
	http.HandleFunc("/replace", replace)
	http.ListenAndServe(":8080", nil)
}
