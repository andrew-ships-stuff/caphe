class Fixture {
  void run(java.sql.PreparedStatement statement, String modelValue) throws Exception {
    statement.setString(1, modelValue);
  }
}
