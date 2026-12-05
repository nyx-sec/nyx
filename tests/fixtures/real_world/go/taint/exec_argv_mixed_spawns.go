package main

import (
	"net/http"
	"os/exec"
)

func both(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("dir")
	prog := r.URL.Query().Get("prog")
	list, run := exec.Command("ls", dir), exec.Command(prog)
	list.Run()
	run.Run()
}

func output(c *exec.Cmd) string {
	out, _ := c.Output()
	return string(out)
}

func nested(w http.ResponseWriter, r *http.Request) {
	prog := r.URL.Query().Get("prog")
	exec.Command("echo", output(exec.Command(prog))).Run()
}

func main() {
	http.HandleFunc("/both", both)
	http.HandleFunc("/nested", nested)
	http.ListenAndServe(":8080", nil)
}
