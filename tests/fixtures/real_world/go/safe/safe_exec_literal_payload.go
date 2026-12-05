package main

import (
	"net/http"
	"os/exec"
)

func uptime(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	cmd = "uptime"
	out, _ := exec.Command(cmd).Output()
	w.Write(out)
}

func clock(w http.ResponseWriter, r *http.Request) {
	cmd := r.URL.Query().Get("cmd")
	if 100 > 50 {
		cmd = "date"
	}
	out, _ := exec.Command(cmd).Output()
	w.Write(out)
}

func status(w http.ResponseWriter, r *http.Request) {
	var cmd string
	if r.URL.Query().Get("verbose") == "1" {
		cmd = "date"
	} else {
		cmd = "uptime"
	}
	cmd += " -u"
	out, _ := exec.Command("sh", "-c", cmd).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/uptime", uptime)
	http.HandleFunc("/clock", clock)
	http.HandleFunc("/status", status)
	http.ListenAndServe(":8080", nil)
}
