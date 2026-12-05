package main

import (
	"net/http"
	"os/exec"
)

func viaSelect(w http.ResponseWriter, r *http.Request) {
	ch := make(chan string, 1)
	ch <- r.URL.Query().Get("cmd")
	cmd := "date"
	select {
	case cmd = <-ch:
	default:
	}
	out, _ := exec.Command("sh", "-c", cmd).Output()
	w.Write(out)
}

func viaClosureRange(w http.ResponseWriter, r *http.Request) {
	cmd := "date"
	pick := func() {
		for _, cmd = range r.URL.Query()["cmd"] {
		}
	}
	pick()
	out, _ := exec.Command("sh", "-c", cmd).Output()
	w.Write(out)
}

func viaParenthesised(w http.ResponseWriter, r *http.Request) {
	cmd := "date"
	func() { (cmd) = r.URL.Query().Get("cmd") }()
	out, _ := exec.Command("sh", "-c", cmd).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/select", viaSelect)
	http.HandleFunc("/range", viaClosureRange)
	http.HandleFunc("/paren", viaParenthesised)
	http.ListenAndServe(":8080", nil)
}
