object Fixture {
  def run(statement: java.sql.PreparedStatement, modelValue: String): Unit = {
    statement.setString(1, modelValue)
  }
}
