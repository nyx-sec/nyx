package main

import "net/http"

type runner struct{}

func (runner) StartProcess(name string, argv []string) error { return nil }
func (runner) Exec(name string, argv ...string) error        { return nil }
func (runner) Command(name string, argv ...string) error     { return nil }

type store struct{ syscall runner }

func local(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	var os runner
	os.StartProcess(q, nil)
	exec := runner{}
	exec.Command(q)
}

func field(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	s := store{}
	s.syscall.Exec(q)
}

func param(w http.ResponseWriter, r *http.Request) {
	run(runner{}, r.URL.Query().Get("q"))
}

func run(syscall runner, q string) {
	syscall.Exec(q)
}

func main() {
	http.HandleFunc("/local", local)
	http.HandleFunc("/field", field)
	http.HandleFunc("/param", param)
	http.ListenAndServe(":8080", nil)
}
