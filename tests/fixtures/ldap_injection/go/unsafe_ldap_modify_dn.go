// Unsafe: the form value is the DN of the entry a modify request changes.
// `uid=x,ou=admins,...` names an entry the handler never meant to touch.
package ldap_modify_unsafe

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func UpdateMail(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	req := ldap.NewModifyRequest(r.FormValue("dn"), nil)
	req.Replace("mail", []string{"user@example.com"})
	conn.Modify(req)
}
