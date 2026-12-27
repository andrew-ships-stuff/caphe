class Fixture {
  void run(java.sql.Statement statement, String modelQuery) throws Exception {
    statement.execute(modelQuery);
  }
}
