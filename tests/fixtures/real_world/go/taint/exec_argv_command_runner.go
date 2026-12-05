package main

import (
	"net/http"
	"os"
	"os/exec"
	"syscall"
)

func shell(w http.ResponseWriter, r *http.Request) {
	script := r.URL.Query().Get("script")
	exec.Command("bash", "-c", script).Run()
}

func wrapped(w http.ResponseWriter, r *http.Request) {
	script := r.URL.Query().Get("script")
	exec.CommandContext(r.Context(), "timeout", "5", "sh", "-c", script).Run()
}

func clone(w http.ResponseWriter, r *http.Request) {
	repo := r.URL.Query().Get("repo")
	exec.Command("git", "clone", repo, "/tmp/checkout").Run()
}

func tool(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("tool")
	exec.Command(name, "--version").Run()
}

func start(w http.ResponseWriter, r *http.Request) {
	prog := r.URL.Query().Get("prog")
	os.StartProcess(prog, []string{prog}, &os.ProcAttr{})
}

func replace(w http.ResponseWriter, r *http.Request) {
	script := r.URL.Query().Get("script")
	syscall.Exec("/bin/sh", []string{"sh", "-c", script}, os.Environ())
}

func thumbnail(w http.ResponseWriter, r *http.Request) {
	file := r.URL.Query().Get("file")
	exec.Command("convert", file, "/tmp/thumb.png").Run()
}

func repeat(w http.ResponseWriter, r *http.Request) {
	check := r.URL.Query().Get("check")
	exec.Command("watch", "-n", "5", check).Run()
}

func batch(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	exec.Command("scripts/deploy.bat", target).Run()
}

func main() {
	http.HandleFunc("/shell", shell)
	http.HandleFunc("/wrapped", wrapped)
	http.HandleFunc("/clone", clone)
	http.HandleFunc("/tool", tool)
	http.HandleFunc("/start", start)
	http.HandleFunc("/replace", replace)
	http.HandleFunc("/thumbnail", thumbnail)
	http.HandleFunc("/repeat", repeat)
	http.HandleFunc("/batch", batch)
	http.ListenAndServe(":8080", nil)
}
