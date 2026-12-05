package main

import (
	"net/http"
	osexec "os/exec"
)

func tool(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("tool")
	osexec.Command(name, "--version").Run()
}

func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if err := osexec.Command("ping", "-c", "1", host).Run(); err != nil {
		w.WriteHeader(http.StatusBadGateway)
	}
}

func main() {
	http.HandleFunc("/tool", tool)
	http.HandleFunc("/ping", ping)
	http.ListenAndServe(":8080", nil)
}
