package fixture

func runParameterizedSQL(db interface{ Query(string, ...any) error }, modelValue string) {
	db.Query("SELECT value FROM items WHERE value = ?", modelValue)
}
