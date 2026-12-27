package fixtures

import (
	"database/sql"
)

func ParameterizedQuery(db *sql.DB, name string) {
	db.Query("SELECT id FROM people WHERE name = ?", name)
}
