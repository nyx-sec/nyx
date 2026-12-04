// Unsafe: ldap.EscapeDN escapes the DN specials but not `*`, `(` or `)`, so
// the user value can still change the search filter.
package ldap_filter_escaped_dn

import (
	"net/http"

	"github.com/go-ldap/ldap/v3"
)

func Lookup(w http.ResponseWriter, r *http.Request) {
	conn, _ := ldap.DialURL("ldap://example.com")
	filter := "(uid=" + ldap.EscapeDN(r.FormValue("user")) + ")"
	req := ldap.NewSearchRequest(
		"ou=people,dc=example,dc=com",
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		[]string{"cn"},
		nil,
	)
	conn.Search(req)
}
