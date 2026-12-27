import java.sql.Statement;

class Fixtures {
    void find(Statement st, String id) throws Exception {
        st.executeQuery("SELECT * FROM people WHERE id = " + id);
    }
}