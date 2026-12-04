// Safe: the DN is fixed and the form value is an attribute value, which is
// sent as a BER octet string and cannot name another entry.
package ldap_modify_values

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func UpdateMail(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	req := ldap.NewModifyRequest("uid=svc,ou=people,dc=example,dc=com", nil)
	req.Replace("mail", []string{r.FormValue("mail")})
	conn.Modify(req)
}
