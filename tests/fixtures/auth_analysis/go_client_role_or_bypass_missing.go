// The stored admin bit is checked, but a request header is accepted in its
// place.  Pinned in `auth_analysis_tests::go_client_role_or_bypass_flags`.
package api

import (
	"net/http"

	"github.com/labstack/echo/v4"
)

type account struct{ IsAdmin bool }

func ResetCache(c echo.Context) error {
	acct := c.Get("account").(*account)
	if acct.IsAdmin || c.Request().Header.Get("X-Support-Admin") == "true" {
		return c.NoContent(http.StatusNoContent)
	}
	return echo.ErrForbidden
}
