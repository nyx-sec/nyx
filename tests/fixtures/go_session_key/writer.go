package jwt_sibling_write

import "net/http"

func updateSetting(r *http.Request) { localKey = []byte(r.FormValue("preference")) }
