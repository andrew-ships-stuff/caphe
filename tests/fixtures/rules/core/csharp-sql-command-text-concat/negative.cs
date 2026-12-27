using System.Data.SqlClient;

class Fixtures {
    void Query(SqlCommand cmd) {
        cmd.CommandText = "SELECT * FROM people WHERE id = @id";
    }
}