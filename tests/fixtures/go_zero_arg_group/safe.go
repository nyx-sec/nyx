package main

import (
	"log/slog"
	"net/http"
	"os/exec"
)

func groupKeys(v slog.Value) []string {
	attrs := v.Group()
	keys := make([]string, 0, len(attrs))
	for _, attr := range attrs {
		keys = append(keys, attr.Key)
	}
	return keys
}

// SAFE: the command line is a constant.
func uptime(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("uptime").Output()
	w.Write(out)
}
