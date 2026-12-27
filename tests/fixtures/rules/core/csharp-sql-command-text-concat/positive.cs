using System.Data.SqlClient;

class Fixtures {
    void Query(SqlCommand cmd, string id) {
        cmd.CommandText = "SELECT * FROM people WHERE id = " + id;
    }
}