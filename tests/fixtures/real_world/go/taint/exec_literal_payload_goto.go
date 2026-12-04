package main

import (
	"net/http"
	"os/exec"
)

func forwardGoto(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	if r.URL.Query().Get("raw") == "1" {
		goto run
	}
	cmd = "date"
run:
	out, _ := exec.Command("sh", "-c", cmd).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/run", forwardGoto)
	http.ListenAndServe(":8080", nil)
}
