package main

import (
	"net/http"
	"os/exec"
)

func onePath(w http.ResponseWriter, r *http.Request) {
	cmd := "date"
	if r.URL.Query().Get("custom") == "1" {
		cmd = r.URL.Query().Get("cmd")
	}
	out, _ := exec.Command(cmd).Output()
	w.Write(out)
}

func twoSpawns(w http.ResponseWriter, r *http.Request) {
	fixed := "date"
	chosen := r.URL.Query().Get("cmd")
	a, b := exec.Command(fixed), exec.Command(chosen)
	a.Run()
	b.Run()
}

func main() {
	http.HandleFunc("/one", onePath)
	http.HandleFunc("/two", twoSpawns)
	http.ListenAndServe(":8080", nil)
}
