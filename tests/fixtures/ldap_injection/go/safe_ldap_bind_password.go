// Safe: the bind DN is fixed and the form value is the password, which is
// sent as a BER octet string and cannot change the entry bound to.
package ldap_bind_password

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func Login(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	if err := conn.Bind("uid=svc,ou=people,dc=example,dc=com", r.FormValue("password")); err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}
