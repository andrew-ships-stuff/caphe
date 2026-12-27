package regression

import (
	"crypto/tls"
	"database/sql"
)

func Query(db *sql.DB, name string) {
	db.Query("SELECT id FROM people WHERE name = " + name)
	db.Query("SELECT id FROM people WHERE name = ?", name)
}

var unsafeClient = tls.Config{InsecureSkipVerify: true}
var safeClient = tls.Config{MinVersion: tls.VersionTLS13}
