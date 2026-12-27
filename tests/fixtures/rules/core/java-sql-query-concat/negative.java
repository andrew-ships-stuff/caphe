import java.sql.PreparedStatement;

class Fixtures {
    void find(PreparedStatement st) throws Exception {
        st.executeQuery("SELECT * FROM people WHERE id = ?");
    }
}