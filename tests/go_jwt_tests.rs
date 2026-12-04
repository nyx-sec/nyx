//! Go JWT verification misuse rules (`go.auth.jwt_*`).
//!
//! Each fixture marks the lines a rule must report with a trailing
//! `// <marker>` comment; every other line must stay silent.

use std::path::Path;

use nyx_scanner::{ast::bench_run_ast_queries, utils::config::Config};

fn assert_rule_lines(rule: &str, marker: &str, code: &str) {
    assert_rule_lines_at("internal/auth/handler.go", rule, marker, code);
}

fn assert_rule_lines_at(path: &str, rule: &str, marker: &str, code: &str) {
    let mut actual: Vec<_> =
        bench_run_ast_queries(code.as_bytes(), Path::new(path), &Config::default())
            .into_iter()
            .filter(|finding| finding.id == rule)
            .map(|finding| finding.line)
            .collect();
    actual.sort_unstable();
    let suffix = format!("// {marker}");
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(index, line)| line.ends_with(&suffix).then_some(index + 1))
        .collect();
    assert_eq!(actual, expected, "{rule}");
}

const UNVERIFIED: &str = "go.auth.jwt_unverified_parse";
const NONE: &str = "go.auth.jwt_none_algorithm";
const IGNORED: &str = "go.auth.jwt_parse_error_ignored";
const UNPINNED: &str = "go.auth.jwt_unpinned_algorithm";

#[test]
fn unverified_claims_are_reported() {
    assert_rule_lines(
        UNVERIFIED,
        "unverified",
        r#"package auth

import (
	"net/http"
	"strings"

	jwtlib "github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	jwtlib.RegisteredClaims
	Role string `json:"role"`
}

func Me(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	p := jwtlib.NewParser()
	token, _, err := p.ParseUnverified(raw, jwtlib.MapClaims{}) // unverified
	if err != nil {
		return
	}
	claims := token.Claims.(jwtlib.MapClaims)
	w.Write([]byte(claims["sub"].(string)))
}

func Role(r *http.Request) string {
	var claims Claims
	if _, _, err := new(jwtlib.Parser).ParseUnverified(r.Header.Get("X-Token"), &claims); err != nil { // unverified
		return ""
	}
	return claims.Role
}

type service struct{ parser *jwtlib.Parser }

func (s *service) subject(raw string) (string, error) {
	token, _, err := s.parser.ParseUnverified(raw, jwtlib.MapClaims{}) // unverified
	if err != nil {
		return "", err
	}
	return token.Claims.GetSubject()
}

func Copied(r *http.Request) string {
	tok, _, err := jwtlib.NewParser().ParseUnverified(r.Header.Get("X-Token"), jwtlib.MapClaims{}) // unverified
	if err != nil {
		return ""
	}
	t := tok
	sub, _ := t.Claims.GetSubject()
	return sub
}
"#,
    );
}

#[test]
fn unverified_header_reads_and_later_verification_are_silent() {
    assert_rule_lines(
        UNVERIFIED,
        "unverified",
        r#"package auth

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

var keys = map[string][]byte{}

// Only the key id is read before the token is verified elsewhere.
func KeyID(raw string) (string, error) {
	token, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return "", err
	}
	kid, _ := token.Header["kid"].(string)
	return kid, nil
}

// The unverified issuer picks the key; the same function then verifies.
func Verify(raw string) (*jwt.Token, error) {
	var peek jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &peek); err != nil {
		return nil, err
	}
	key, ok := keys[peek.Issuer]
	if !ok {
		return nil, errors.New("unknown issuer")
	}
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected method")
		}
		return key, nil
	})
}

// Only the format is checked.
func WellFormed(raw string) bool {
	_, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	return err == nil
}
"#,
    );
}

#[test]
fn another_unverified_parse_or_claim_check_is_no_verification() {
    assert_rule_lines(
        UNVERIFIED,
        "unverified",
        r#"package auth

import (
	"net/http"
	"time"

	jwtv4 "github.com/golang-jwt/jwt/v4"
	"github.com/golang-jwt/jwt/v5"
)

func Login(w http.ResponseWriter, r *http.Request) {
	p := jwt.NewParser()
	access, _, err := p.ParseUnverified(r.Header.Get("X-Access"), jwt.MapClaims{}) // unverified
	if err != nil {
		return
	}
	id, _, err := p.ParseUnverified(r.Header.Get("X-Id"), jwt.MapClaims{}) // unverified
	if err != nil {
		return
	}
	sub, _ := access.Claims.GetSubject()
	email, _ := id.Claims.(jwt.MapClaims)["email"].(string)
	w.Write([]byte(sub + email))
}

func Fresh(r *http.Request) string {
	claims := jwtv4.MapClaims{}
	if _, _, err := new(jwtv4.Parser).ParseUnverified(r.Header.Get("X-Token"), claims); err != nil { // unverified
		return ""
	}
	if !claims.VerifyExpiresAt(time.Now().Unix(), true) {
		return ""
	}
	return claims["sub"].(string)
}
"#,
    );
}

#[test]
fn unverified_expiry_reads_and_parse_helpers_are_silent() {
    assert_rule_lines(
        UNVERIFIED,
        "unverified",
        r#"package client

import (
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// A client checks whether its own cached token needs a refresh.
func expired(access string) bool {
	claims := jwt.RegisteredClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(access, &claims); err != nil {
		return true
	}
	return claims.ExpiresAt == nil || claims.ExpiresAt.Before(time.Now())
}

func expiresAt(access string) (time.Time, error) {
	tok, _, err := jwt.NewParser().ParseUnverified(access, jwt.MapClaims{})
	if err != nil || tok == nil {
		return time.Time{}, err
	}
	exp, err := tok.Claims.GetExpirationTime()
	if err != nil || exp == nil {
		return time.Time{}, err
	}
	return exp.Time, nil
}

// Helpers hand the unverified claims to a caller that picks the key.
func ParseUnverifiedClaims(raw string) (jwt.MapClaims, error) {
	tok, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return nil, err
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("claims")
	}
	return claims, nil
}

func peek(raw string) (*jwt.Token, error) {
	t, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	return t, err
}

func keyID(raw string) string {
	t, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil || t == nil {
		return ""
	}
	h := t
	kid, _ := h.Header["kid"].(string)
	return kid
}
"#,
    );
}

#[test]
fn unverified_needs_a_jwt_import() {
    assert_rule_lines(
        UNVERIFIED,
        "unverified",
        r#"package auth

import "example.com/tokens"

func Subject(p *tokens.Parser, raw string) string {
	token, _, _ := p.ParseUnverified(raw, nil)
	return token.Subject
}
"#,
    );
}

#[test]
fn jwx_parse_without_verification_is_reported() {
    assert_rule_lines(
        UNVERIFIED,
        "unverified",
        r#"package auth

import (
	"net/http"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func Insecure(r *http.Request) string {
	token, err := jwt.ParseInsecure([]byte(r.Header.Get("X-Token"))) // unverified
	if err != nil {
		return ""
	}
	return token.Subject()
}

func NoVerify(r *http.Request) string {
	token, err := jwt.Parse([]byte(r.Header.Get("X-Token")), jwt.WithVerify(false)) // unverified
	if err != nil {
		return ""
	}
	return token.Subject()
}

func Both(r *http.Request) string {
	a, err := jwt.Parse([]byte(r.Header.Get("X-A")), jwt.WithVerify(false)) // unverified
	if err != nil {
		return ""
	}
	b, err := jwt.Parse([]byte(r.Header.Get("X-B")), jwt.WithVerify(false)) // unverified
	if err != nil {
		return ""
	}
	return a.Subject() + b.Subject()
}

func Verified(r *http.Request, key []byte) string {
	token, err := jwt.Parse([]byte(r.Header.Get("X-Token")), jwt.WithKey(jwa.HS256, key), jwt.WithVerify(true))
	if err != nil {
		return ""
	}
	return token.Subject()
}
"#,
    );
}

#[test]
fn keyfunc_returning_the_none_key_is_reported() {
    assert_rule_lines(
        NONE,
        "none",
        r#"package auth

import (
	"errors"

	"github.com/golang-jwt/jwt/v4"
)

func Parse(raw string, secret []byte) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if t.Method == jwt.SigningMethodNone {
			return jwt.UnsafeAllowNoneSignatureType, nil // none
		}
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected method")
		}
		return secret, nil
	})
}

func lookup(t *jwt.Token) (interface{}, error) {
	return jwt.UnsafeAllowNoneSignatureType, nil // none
}

// Signing an unsigned token is not a verification.
func Unsigned(claims jwt.MapClaims) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
}

func signingKey() (interface{}, error) {
	return jwt.UnsafeAllowNoneSignatureType, nil
}
"#,
    );
}

#[test]
fn discarded_parse_error_is_reported_unless_valid_is_read() {
    assert_rule_lines(
        IGNORED,
        "ignored",
        r#"package auth

import (
	"errors"
	"log"

	"github.com/golang-jwt/jwt/v5"
)

func keyFor(t *jwt.Token) (interface{}, error) {
	if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
		return nil, errors.New("unexpected method")
	}
	return []byte("k"), nil
}

func Subject(raw string) string {
	token, _ := jwt.Parse(raw, keyFor) // ignored
	claims := token.Claims.(jwt.MapClaims)
	return claims["sub"].(string)
}

func Role(raw string) string {
	var claims jwt.MapClaims
	_, _ = jwt.ParseWithClaims(raw, &claims, keyFor) // ignored
	return claims["role"].(string)
}

func Owner(raw string) string {
	claims := jwt.MapClaims{}
	tok, _ := jwt.ParseWithClaims(raw, claims, keyFor) // ignored
	log.Printf("alg %s", tok.Method.Alg())
	return claims["owner"].(string)
}

func Checked(raw string) string {
	token, _ := jwt.Parse(raw, keyFor)
	if token == nil || !token.Valid {
		return ""
	}
	return token.Claims.(jwt.MapClaims)["sub"].(string)
}

func WithError(raw string) string {
	token, err := jwt.Parse(raw, keyFor)
	if err != nil {
		return ""
	}
	return token.Claims.(jwt.MapClaims)["sub"].(string)
}

func HandedOn(raw string) string {
	token, _ := jwt.Parse(raw, keyFor)
	return subjectOf(token)
}

func subjectOf(token *jwt.Token) string {
	if !token.Valid {
		return ""
	}
	return token.Claims.(jwt.MapClaims)["sub"].(string)
}
"#,
    );
}

#[test]
fn keyfunc_without_method_check_is_reported() {
    assert_rule_lines(
        UNPINNED,
        "unpinned",
        r#"package auth

import (
	"net/http"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

func Inline(r *http.Request) bool {
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	token, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { // unpinned
		return []byte(os.Getenv("JWT_SECRET")), nil
	})
	return err == nil && token.Valid
}

func Local(raw string) bool {
	keyFunc := func(t *jwt.Token) (interface{}, error) {
		kid, _ := t.Header["kid"].(string)
		return []byte(kid), nil
	}
	token, err := jwt.ParseWithClaims(raw, &jwt.RegisteredClaims{}, keyFunc) // unpinned
	return err == nil && token.Valid
}

func publicKey(_ *jwt.Token) (interface{}, error) {
	return []byte(os.Getenv("RSA_PUBLIC_KEY")), nil
}

func Declared(raw string) bool {
	p := jwt.NewParser(jwt.WithExpirationRequired())
	token, err := p.Parse(raw, publicKey) // unpinned
	return err == nil && token.Valid
}

func Options(raw string) bool {
	token, err := jwt.Parse(raw, publicKey, jwt.WithIssuer("me")) // unpinned
	return err == nil && token.Valid
}
"#,
    );
}

#[test]
fn pinned_or_unseen_keyfuncs_are_silent() {
    assert_rule_lines(
        UNPINNED,
        "unpinned",
        r#"package auth

import (
	"errors"
	"net/url"
	"text/template"

	jwtv4 "github.com/golang-jwt/jwt/v4"
	"github.com/golang-jwt/jwt/v5"
)

var secret = []byte("k")

func Asserted(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected method")
		}
		return secret, nil
	})
}

func Alg(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		if t.Header["alg"] != "HS256" {
			return nil, errors.New("unexpected method")
		}
		return secret, nil
	})
}

func plain(t *jwt.Token) (interface{}, error) { return secret, nil }

func ValidMethods(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, plain, jwt.WithValidMethods([]string{"HS256"}))
}

func ParserOption(raw string) (*jwt.Token, error) {
	p := jwt.NewParser(jwt.WithValidMethods([]string{"HS256"}), jwt.WithLeeway(5))
	return p.Parse(raw, plain)
}

func V4Struct(raw string) (*jwtv4.Token, error) {
	p := &jwtv4.Parser{ValidMethods: []string{"HS256"}}
	return p.Parse(raw, func(t *jwtv4.Token) (interface{}, error) { return secret, nil })
}

func V4Field(raw string) (*jwtv4.Token, error) {
	var p jwtv4.Parser
	p.ValidMethods = []string{"RS256"}
	return p.Parse(raw, func(t *jwtv4.Token) (interface{}, error) { return secret, nil })
}

func Delegated(raw string, lookup func(*jwt.Token) (interface{}, error)) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return lookup(t) })
}

type verifier struct{ parser *jwt.Parser }

func (v *verifier) key(t *jwt.Token) (interface{}, error) { return secret, nil }

func (v *verifier) Field(raw string) (*jwt.Token, error) {
	return v.parser.Parse(raw, v.key)
}

func Spread(raw string, opts ...jwt.ParserOption) (*jwt.Token, error) {
	return jwt.Parse(raw, plain, opts...)
}

func configure(p *jwtv4.Parser) { p.ValidMethods = []string{"HS256"} }

func Configured(raw string) (*jwtv4.Token, error) {
	p := &jwtv4.Parser{}
	configure(p)
	return p.Parse(raw, func(t *jwtv4.Token) (interface{}, error) { return secret, nil })
}

func Lookalikes(raw string) {
	u, _ := url.Parse(raw)
	_ = u
	t := template.New("x")
	t.Parse(raw)
}

type cache struct{}

func (cache) Parse(raw string, fill interface{}) {}

func Shadowed(raw string, jwt cache) {
	jwt.Parse(raw, plain)
}
"#,
    );
}

#[test]
fn test_files_are_skipped() {
    assert_rule_lines_at(
        "internal/auth/handler_test.go",
        UNPINNED,
        "unpinned",
        r#"package auth

import "github.com/golang-jwt/jwt/v5"

func parse(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return []byte("k"), nil })
}
"#,
    );
}
