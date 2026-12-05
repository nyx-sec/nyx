//! Go cookie attribute rules (`go.config.insecure_cookie_*`).
//!
//! A line that must be reported ends with `// want:` and the rules it
//! reports (`secure`, `httponly`); every other line must stay silent.

use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

const SECURE: &str = "go.config.insecure_cookie_secure";
const HTTP_ONLY: &str = "go.config.insecure_cookie_httponly";

fn reported(path: &str, rule: &str, code: &str) -> Vec<usize> {
    let mut lines: Vec<_> =
        bench_run_ast_queries(code.as_bytes(), Path::new(path), &Config::default())
            .into_iter()
            .filter(|finding| finding.id == rule)
            .map(|finding| finding.line)
            .collect();
    lines.sort_unstable();
    lines
}

fn expected(code: &str, marker: &str) -> Vec<usize> {
    code.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let (_, want) = line.split_once("// want:")?;
            want.split_whitespace()
                .any(|w| w == marker)
                .then_some(index + 1)
        })
        .collect()
}

fn assert_cookie_lines(code: &str) {
    let path = "internal/web/handler.go";
    assert_eq!(
        reported(path, SECURE, code),
        expected(code, "secure"),
        "{SECURE}"
    );
    assert_eq!(
        reported(path, HTTP_ONLY, code),
        expected(code, "httponly"),
        "{HTTP_ONLY}"
    );
}

#[test]
fn net_http_cookie_literals() {
    assert_cookie_lines(
        r#"package web

import (
	"net/http"
	"time"
)

type Config struct{ Secure bool }

func Login(w http.ResponseWriter, r *http.Request, token string, cfg Config) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token}) // want: secure httponly
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: false, HttpOnly: true}) // want: secure
	http.SetCookie(w, &http.Cookie{Name: "auth_token", Value: token, Secure: true, HttpOnly: false}) // want: httponly
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: token, HttpOnly: true, SameSite: http.SameSiteNoneMode}) // want: secure
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: cfg.Secure, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: r.TLS != nil, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark", Secure: true})
	http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: token, Secure: true})
	http.SetCookie(w, &http.Cookie{Name: "lang", Value: "en"}) // want: secure
}

func Logout(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", Expires: time.Unix(0, 0)})
	http.SetCookie(w, &http.Cookie{Name: "remember_me", Expires: time.Now().Add(-time.Hour)})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: ""})
}

func Client(req *http.Request, jar http.CookieJar, token string) {
	req.AddCookie(&http.Cookie{Name: "session", Value: token})
	jar.SetCookies(req.URL, []*http.Cookie{{Name: "session", Value: token}})
}
"#,
    );
}

#[test]
fn cookie_held_in_a_local() {
    assert_cookie_lines(
        r#"package web

import (
	"net/http"
	"time"
)

type Config struct{ Secure bool }

func harden(c *http.Cookie) { c.Secure = true }

func Plain(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: "session", Value: token} // want: secure httponly
	c.Path = "/"
	c.Expires = time.Now().Add(time.Hour)
	http.SetCookie(w, c)
}

func Value(w http.ResponseWriter, token string) {
	c := http.Cookie{Name: "jwt", Value: token, HttpOnly: true} // want: secure
	http.SetCookie(w, &c)
}

func Completed(w http.ResponseWriter, token string, cfg Config) {
	c := &http.Cookie{Name: "session", Value: token}
	c.Secure = cfg.Secure
	c.HttpOnly = true
	http.SetCookie(w, c)
}

func Helper(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: "session", Value: token}
	harden(c)
	http.SetCookie(w, c)
}

func Built(token string) *http.Cookie {
	return &http.Cookie{Name: "session", Value: token}
}

func Reassigned(w http.ResponseWriter, token string, other *http.Cookie) {
	c := &http.Cookie{Name: "session", Value: token}
	c = other
	http.SetCookie(w, c)
}

func Closure(w http.ResponseWriter, token string, tls bool) {
	c := &http.Cookie{Name: "session", Value: token, HttpOnly: true}
	set := func() { c.Secure = tls }
	set()
	http.SetCookie(w, c)
}

func New(w http.ResponseWriter, token string) {
	c := new(http.Cookie) // want: secure httponly
	c.Name = "session_id"
	c.Value = token
	http.SetCookie(w, c)
}

func Declared(w http.ResponseWriter, token string) {
	var c http.Cookie // want: secure
	c.Name = "prefs"
	c.Value = token
	http.SetCookie(w, &c)
}

func Header(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: "session", Value: token, HttpOnly: true} // want: secure
	w.Header().Add("Set-Cookie", c.String())
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: "auth", Value: token, Secure: true}).String()) // want: httponly
}

func Deleted(w http.ResponseWriter) {
	c := &http.Cookie{Name: "session", Value: "x"}
	c.MaxAge = -1
	http.SetCookie(w, c)
}

func Two(w http.ResponseWriter, a, b string) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: a, Secure: true, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: b, HttpOnly: true}) // want: secure
}

func Scoped(w http.ResponseWriter, token string) {
	handle := func() {
		c := &http.Cookie{Name: "session", Value: token, HttpOnly: true} // want: secure
		http.SetCookie(w, c)
	}
	other := func() {
		c := &http.Cookie{Name: "session", Value: token, HttpOnly: true, Secure: true}
		http.SetCookie(w, c)
	}
	handle()
	other()
}
"#,
    );
}

#[test]
fn constant_flags() {
    assert_cookie_lines(
        r#"package web

import "net/http"

const secureCookies = false
const sessionCookie = "session"

type cookieOpts struct {
	Name     string
	Secure   bool
	HttpOnly bool
}

func Const(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Secure: secureCookies, HttpOnly: true}) // want: secure
}

func Shadowed(w http.ResponseWriter, token string, secureCookies bool) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Secure: secureCookies, HttpOnly: true})
}

func Local(w http.ResponseWriter, token string) {
	opts := cookieOpts{Name: "session", Secure: false, HttpOnly: true}
	http.SetCookie(w, &http.Cookie{Name: opts.Name, Value: token, Secure: opts.Secure, HttpOnly: opts.HttpOnly}) // want: secure
}

func LocalWritten(w http.ResponseWriter, token string, tls bool) {
	opts := cookieOpts{Name: "session", Secure: false, HttpOnly: true}
	if tls {
		opts.Secure = true
	}
	http.SetCookie(w, &http.Cookie{Name: opts.Name, Value: token, Secure: opts.Secure, HttpOnly: opts.HttpOnly})
}

func LocalAddressed(w http.ResponseWriter, token string, tune func(*cookieOpts)) {
	opts := cookieOpts{Name: "session", Secure: false, HttpOnly: true}
	tune(&opts)
	http.SetCookie(w, &http.Cookie{Name: opts.Name, Value: token, Secure: opts.Secure, HttpOnly: opts.HttpOnly})
}
"#,
    );
}

#[test]
fn packages_resolve_through_imports() {
    assert_cookie_lines(
        r#"package web

import (
	nethttp "net/http"

	http "example.com/fake/cookies"
)

func Aliased(w nethttp.ResponseWriter, token string) {
	nethttp.SetCookie(w, &nethttp.Cookie{Name: "session", Value: token}) // want: secure httponly
}

func Lookalike(w nethttp.ResponseWriter, token string) {
	http.Send(w, &http.Cookie{Name: "session", Value: token})
}
"#,
    );
    assert_cookie_lines(
        r#"package web

import "net/http"

type recorder struct{}

func (recorder) SetCookie(w http.ResponseWriter, c *http.Cookie) {}

func Shadow(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: "session", Value: token}
	{
		http := recorder{}
		http.SetCookie(w, c)
	}
}
"#,
    );
}

#[test]
fn gin_and_echo_contexts() {
    assert_cookie_lines(
        r#"package web

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

type Config struct{ Secure bool }

type macaron struct{}

func (macaron) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {}

func Routes(r *gin.Engine, cfg Config) {
	r.POST("/login", func(c *gin.Context) {
		c.SetCookie("session", c.Query("t"), 3600, "/", "", false, true) // want: secure
		c.SetCookie("session", c.Query("t"), 3600, "/", "", true, false) // want: httponly
		c.SetCookie("session", c.Query("t"), 3600, "/", "", cfg.Secure, true)
		c.SetCookie("session", "", -1, "/", "", false, false)
		c.SetCookie("theme", "dark", 3600, "/", "", true, false)
		c.SetCookieData(&http.Cookie{Name: "token", Value: c.Query("t"), HttpOnly: true}) // want: secure
	})
}

func NotGin(m macaron, token string) {
	m.SetCookie("session", token, 3600, "/", "", false, false)
}

func Echo(c echo.Context) error {
	cookie := new(http.Cookie) // want: secure httponly
	cookie.Name = "sessionid"
	cookie.Value = c.QueryParam("t")
	c.SetCookie(cookie)
	c.SetCookie(&http.Cookie{Name: "authToken", Value: "x", Secure: true, HttpOnly: true})
	return nil
}
"#,
    );
    // echo v5 hands handlers a `*echo.Context`.
    assert_cookie_lines(
        r#"package web

import (
	"net/http"

	"github.com/labstack/echo/v5"
)

func Echo(c *echo.Context) error {
	c.SetCookie(&http.Cookie{Name: "session", Value: c.FormValue("t")}) // want: secure httponly
	return nil
}
"#,
    );
}

#[test]
fn session_store_options() {
    assert_cookie_lines(
        r#"package web

import (
	"net/http"

	"github.com/gorilla/sessions"
)

type Config struct{ Secure bool }

var store = sessions.NewCookieStore([]byte("k"))

func init() {
	store.Options = &sessions.Options{Path: "/", MaxAge: 3600} // want: secure httponly
}

func Hardened(cfg Config) {
	s := sessions.NewCookieStore([]byte("k"))
	s.Options = &sessions.Options{Path: "/", MaxAge: 3600, HttpOnly: true}
	s.Options.Secure = cfg.Secure
}

func PerSession(w http.ResponseWriter, r *http.Request) {
	sess, _ := store.Get(r, "app")
	sess.Options = &sessions.Options{Path: "/", HttpOnly: true, Secure: false} // want: secure
	sess.Save(r, w)
	sess.Options = &sessions.Options{Path: "/", HttpOnly: true, Secure: true}
	sess.Options = &sessions.Options{MaxAge: -1}
}

func Local() *sessions.CookieStore {
	opts := &sessions.Options{Path: "/", Secure: true} // want: httponly
	return &sessions.CookieStore{Options: opts}
}
"#,
    );
    assert_cookie_lines(
        r#"package web

import (
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
)

func Store() sessions.Store {
	store := cookie.NewStore([]byte("k"))
	store.Options(sessions.Options{Path: "/", MaxAge: 86400}) // want: secure httponly
	return store
}
"#,
    );
}

#[test]
fn set_cookie_header_strings() {
    assert_cookie_lines(
        r#"package web

import (
	"fmt"
	"net/http"
)

func Raw(w http.ResponseWriter, token, attrs string) {
	w.Header().Set("Set-Cookie", "session="+token+"; Path=/") // want: secure httponly
	w.Header().Add("set-cookie", "lang=en") // want: secure
	w.Header().Set("Set-Cookie", "session="+token+"; Path=/; Secure; HttpOnly")
	w.Header().Set("Set-Cookie", fmt.Sprintf("sid=%s; Path=/; HttpOnly", token)) // want: secure
	w.Header().Set("Set-Cookie", "session=; Max-Age=0")
	w.Header().Set("Set-Cookie", "session="+token+attrs)
	w.Header().Set("Set-Cookie", "session="+token+"; "+attrs)
	w.Header().Set("Set-Cookie", token)
	w.Header().Set("X-Session", "session="+token)
}

func Request(req *http.Request, token string) {
	req.Header.Set("Set-Cookie", "session="+token)
}
"#,
    );
}

#[test]
fn cleared_and_constant_values() {
    assert_cookie_lines(
        r#"package web

import (
	"net/http"
	"strconv"
	"time"
)

func Logout(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", Expires: time.Now()})
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/"})
	c := new(http.Cookie)
	c.Name = "session"
	http.SetCookie(w, c)
}

func Markers(w http.ResponseWriter, user string, exp time.Time) {
	http.SetCookie(w, &http.Cookie{Name: "authenticated", Value: "1", Secure: true})
	http.SetCookie(w, &http.Cookie{Name: "comment_author", Value: user, Secure: true})
	http.SetCookie(w, &http.Cookie{Name: "session_expires_at", Value: strconv.FormatInt(exp.Unix(), 10), Secure: true})
	http.SetCookie(w, &http.Cookie{Name: "authorization", Value: user, Secure: true}) // want: httponly
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "1"}) // want: secure
}
"#,
    );
}

#[test]
fn names_resolve_in_scope() {
    assert_cookie_lines(
        r#"package web

import "net/http"

var tlsOn = false

var shared = &http.Cookie{Name: "pref", Value: "x", Secure: true}

var opts = struct{ Secure, HttpOnly bool }{Secure: true, HttpOnly: true}

func init() { opts.Secure = tlsOn || opts.Secure }

type cookieOpts struct{ Secure, HttpOnly bool }

func OtherBlock(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method == "HEAD" {
		opts := cookieOpts{}
		const tlsOn = false
		shared := &http.Cookie{Name: "session", Value: token}
		_, _, _ = opts.Secure, tlsOn, shared.Name
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: opts.Secure, HttpOnly: opts.HttpOnly})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: tlsOn, HttpOnly: true})
	http.SetCookie(w, shared)
}

func SameBlock(w http.ResponseWriter, token string) {
	const tlsOn = false
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: tlsOn, HttpOnly: true}) // want: secure
}

// `:=` reuses c, which a closure made before it hardens.
func Reused(w http.ResponseWriter, token string) {
	var c *http.Cookie
	harden := func() { c.Secure, c.HttpOnly = true, true }
	c, ok := &http.Cookie{Name: "session", Value: token}, token != ""
	_ = ok
	harden()
	http.SetCookie(w, c)
}
"#,
    );
}

#[test]
fn session_options_written_elsewhere() {
    assert_cookie_lines(
        r#"package web

import (
	"net/http"

	"github.com/gorilla/sessions"
)

type Config struct{ Secure bool }

var store = sessions.NewCookieStore([]byte("k"))

func init() {
	store.Options = &sessions.Options{Path: "/", MaxAge: 3600, HttpOnly: true}
}

func Configure(cfg Config) {
	store.Options.Secure = cfg.Secure
}

func Login(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	session.Options = &sessions.Options{Path: "/", HttpOnly: true} // want: secure
	session.Save(r, w)
}

func Logout(w http.ResponseWriter, r *http.Request) {
	session, _ := store.Get(r, "app")
	session.Options.MaxAge = -1
	session.Save(r, w)
}
"#,
    );
}

#[test]
fn test_files_stay_silent() {
    let code = r#"package web

import "net/http"

func TestLogin(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "fixture"})
}
"#;
    assert!(reported("internal/web/handler_test.go", SECURE, code).is_empty());
    assert!(reported("internal/web/handler_test.go", HTTP_ONLY, code).is_empty());
    assert_eq!(reported("internal/web/handler.go", SECURE, code), vec![6]);
}
