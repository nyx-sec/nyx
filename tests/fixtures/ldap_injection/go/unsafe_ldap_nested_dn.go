// Unsafe: the request is built inside the call that sends it, and the DN it
// deletes comes from the form.
package ldap_nested_dn

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func Remove(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	dn := r.FormValue("dn")
	conn.Del(ldap.NewDelRequest(dn, nil))
}
