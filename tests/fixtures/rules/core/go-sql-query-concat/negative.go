package fixtures

import "database/sql"

func safeRun(db *sql.DB, value string) { db.Query("SELECT * FROM users WHERE name = ?", value) }
