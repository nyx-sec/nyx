// gin: an admin flag read from the query string decides who may read the
// whole user list.  Pinned in
// `auth_analysis_tests::go_client_role_query_flag_flags`.
package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func ListAllUsers(c *gin.Context) {
	isSuperuser := c.Query("superuser") == "true"
	if !isSuperuser {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
	c.JSON(http.StatusOK, loadUsers())
}

func loadUsers() []string { return nil }
