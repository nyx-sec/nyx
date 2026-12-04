package main

import (
	"fmt"
	"net/http"
	"os/exec"
	"strings"
)

func renamed(w http.ResponseWriter, r *http.Request) {
	cmd := "date"
	saved := cmd
	chosen := strings.TrimSpace(r.URL.Query().Get("cmd"))
	cmd = chosen
	fmt.Fprintln(w, saved, exec.Command(cmd).Run())
}

func main() {
	http.HandleFunc("/renamed", renamed)
	http.ListenAndServe(":8080", nil)
}
