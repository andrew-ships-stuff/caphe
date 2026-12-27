package fixture

func runAIOutputSQL(db interface{ Query(string, ...any) error }, modelQuery string) {
	db.Query(modelQuery)
}
