def find(cursor, name):
    return cursor.execute("SELECT * FROM people WHERE name = ?", (name,))