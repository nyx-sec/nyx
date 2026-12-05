// Safe: each request is built inside the call that sends it, with a fixed
// DN.  The form values are passwords and a flag, which cannot change the
// entry the operation names.
package ldap_nested_requests

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

const svc = "uid=svc,ou=people,dc=example,dc=com"

func ChangePassword(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	oldPw := r.FormValue("old")
	newPw := r.FormValue("new")
	conn.PasswordModify(ldap.NewPasswordModifyRequest(svc, oldPw, newPw))
}

func Login(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	pw := r.FormValue("password")
	conn.SimpleBind(ldap.NewSimpleBindRequest(svc, pw, nil))
}

func Rename(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	keep := r.FormValue("keep") == "1"
	conn.ModifyDN(ldap.NewModifyDNRequest(svc, "uid=svc2", !keep, ""))
}
