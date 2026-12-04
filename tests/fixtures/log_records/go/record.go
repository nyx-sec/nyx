package audit

import (
    "fmt"
    "log"
    "net/http"
    "os"
    "strings"
)

func direct(r *http.Request) {
    log.Println(r.FormValue("label")) // record
}

func quoted(r *http.Request) {
    name := r.FormValue("label")
    log.Printf("label=%q", name)
}

func mixed(r *http.Request) {
    name := r.FormValue("label")
    log.Printf("old=%q new=%s", name, name) // record
}

func normalized(r *http.Request) {
    value := strings.ReplaceAll(r.FormValue("label"), "\n", "")
    value = strings.ReplaceAll(value, "\r", "")
    log.Print(value)
}

func partial(r *http.Request) {
    value := strings.ReplaceAll(r.FormValue("label"), "\r", "")
    log.Print(value) // record
}

func mapped(r *http.Request) {
    clean := strings.Map(func(ch rune) rune {
        if ch == '\r' || ch == '\n' { return '-' }
        return ch
    }, r.FormValue("label"))
    log.Println(clean)
}

func requestDiagnostic(r *http.Request) {
    fmt.Fprintln(os.Stderr, r.URL.Query().Get("label")) // record
}

func consoleOutput() {
    fmt.Fprintln(os.Stdout, os.Getenv("DISPLAY_NAME"))
}

type recordText string

func (v recordText) Format(state fmt.State, verb rune) {
    state.Write([]byte(v))
}

func customFormat(r *http.Request) {
    value := recordText(r.FormValue("label"))
    log.Printf("value=%q", value) // record
}

func replacement(r *http.Request) {
    value := strings.ReplaceAll(r.FormValue("label"), "\r", "")
    value = r.FormValue("replacement")
    value = strings.ReplaceAll(value, "\n", "")
    log.Println(value) // record
}

func appendRecord(r *http.Request) {
    f, err := os.OpenFile("audit.log", os.O_WRONLY|os.O_APPEND, 0600)
    if err != nil { return }
    defer f.Close()
    fmt.Fprintf(f, "name=%s", r.PostFormValue("alias")) // record
}

func otherFile(r *http.Request) {
    f, err := os.OpenFile("selection.txt", os.O_WRONLY|os.O_APPEND, 0600)
    if err != nil { return }
    fmt.Fprintln(f, r.FormValue("alias"))
}

func replacedFile(r *http.Request, dest *os.File) {
    f, err := os.OpenFile("audit.log", os.O_WRONLY|os.O_APPEND, 0600)
    if err != nil { return }
    defer f.Close()
    f = dest
    fmt.Fprintln(f, r.FormValue("alias"))
}
