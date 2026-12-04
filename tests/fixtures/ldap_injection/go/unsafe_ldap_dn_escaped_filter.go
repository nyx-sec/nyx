// Unsafe: ldap.EscapeFilter escapes the filter specials but not `,`, `+` or
// `=`, so the user value can still name another entry in the DN.
package ldap_dn_escaped_filter

import (
	"fmt"
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func UpdateMail(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	user := ldap.EscapeFilter(r.FormValue("user"))
	dn := fmt.Sprintf("uid=%s,ou=people,dc=example,dc=com", user)
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("mail", []string{"user@example.com"})
	conn.Modify(req)
}
