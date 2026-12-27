package fixtures

import (
	"database/sql"
	"fmt"
)

func Query(db *sql.DB, name string) {
	db.Query(fmt.Sprintf("SELECT id FROM people WHERE name = '%s'", name))
}
