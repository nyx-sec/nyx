package main

import (
	"net/http"
	"os"
	"path/filepath"
)

func readFixed(dir, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, name))
}

func openLabelled(label, path string) ([]byte, error) {
	_ = label
	return os.ReadFile(path)
}

// SAFE: both formals are constants.
func fixedReport(w http.ResponseWriter, r *http.Request) {
	data, _ := readFixed("/srv/reports", "summary.txt")
	_ = data
}

// SAFE: the query value only reaches `label`, which is never read as a path.
func labelledReport(w http.ResponseWriter, r *http.Request) {
	label := r.URL.Query().Get("label")
	data, _ := openLabelled(label, "/srv/reports/summary.txt")
	_ = data
}
