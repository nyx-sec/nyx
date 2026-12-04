package main

import (
	"net/http"
	"os"
	"syscall"
)

const tool = "/usr/local/bin/report"

func report(w http.ResponseWriter, r *http.Request) {
	lang := r.URL.Query().Get("lang")
	attr := &os.ProcAttr{Env: []string{"LANG=" + lang}}
	if _, err := os.StartProcess(tool, []string{"report", "--quiet"}, attr); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func replace(env []string) error {
	return syscall.Exec(tool, []string{"report", "--all"}, env)
}

func main() {
	http.HandleFunc("/report", report)
	if err := replace(os.Environ()); err != nil {
		panic(err)
	}
}
