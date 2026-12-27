def find(cursor, name):
    return cursor.execute(f"SELECT * FROM people WHERE name = '{name}'")