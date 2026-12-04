// Safe: ldap.EscapeDN applies RFC 4514 escaping to the user value before it
// becomes one RDN value of the DN.
package ldap_escaped_dn

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func UpdateMail(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	dn := "uid=" + ldap.EscapeDN(r.FormValue("user")) + ",ou=people,dc=example,dc=com"
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("mail", []string{"user@example.com"})
	conn.Modify(req)
}
