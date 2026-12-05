package main

import (
	"log/slog"
	"net/http"
	"os/exec"
)

// groupSize calls slog's Value.Group(), which takes no arguments. It is not a
// router group and must not stop the scan of this file.
func groupSize(v slog.Value) int {
	attrs := v.Group()
	return len(attrs)
}

// VULN: the query parameter reaches a shell command unchanged.
func pingHost(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}

func main() {
	http.HandleFunc("/ping", pingHost)
	http.ListenAndServe(":8080", nil)
}
