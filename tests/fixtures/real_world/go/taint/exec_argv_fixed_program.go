package main

import (
	"net/http"
	"os"
	"os/exec"
)

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	cmd := exec.Command("ping", "-c", "1", host)
	if err := cmd.Run(); err != nil {
		w.WriteHeader(http.StatusBadGateway)
	}
}

func list(w http.ResponseWriter, r *http.Request) {
	dir := r.FormValue("dir")
	if _, err := exec.Command("ls", "-la", dir).Output(); err != nil {
		w.WriteHeader(http.StatusNotFound)
	}
}

func lookup(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if err := exec.CommandContext(r.Context(), "/usr/bin/nslookup", name).Run(); err != nil {
		w.WriteHeader(http.StatusBadGateway)
	}
}

func identify(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if _, err := os.StartProcess("/usr/bin/file", []string{"file", path}, &os.ProcAttr{}); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func main() {
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/list", list)
	http.HandleFunc("/lookup", lookup)
	http.HandleFunc("/identify", identify)
	http.ListenAndServe(":8080", nil)
}
