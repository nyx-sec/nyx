// Unsafe: the user name is formatted into the bind DN unescaped, so
// `x,ou=services` binds as an entry outside ou=people.
package ldap_bind_unsafe

import (
	"fmt"
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func Login(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	dn := fmt.Sprintf("uid=%s,ou=people,dc=example,dc=com", r.FormValue("user"))
	if err := conn.Bind(dn, r.FormValue("password")); err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}
}
