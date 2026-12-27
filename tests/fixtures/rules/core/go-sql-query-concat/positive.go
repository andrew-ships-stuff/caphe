package fixtures

import "database/sql"

func run(db *sql.DB, value string) { db.Query("SELECT * FROM users WHERE name = " + value) }
