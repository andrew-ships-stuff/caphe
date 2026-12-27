object Fixture {
  def run(statement: java.sql.Statement, modelQuery: String): Unit = {
    statement.execute(modelQuery)
  }
}
