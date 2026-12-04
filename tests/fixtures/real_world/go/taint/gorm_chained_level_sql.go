package main

import (
	"net/http"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type User struct{ Name string }

func list(w http.ResponseWriter, r *http.Request) {
	col := r.URL.Query().Get("col")
	db, err := gorm.Open(sqlite.Open("app.db"), &gorm.Config{})
	if err != nil {
		return
	}
	var users []User
	db.Where("active = ?", true).Select(col).Find(&users)
}

func main() {
	http.HandleFunc("/list", list)
	http.ListenAndServe(":8080", nil)
}
