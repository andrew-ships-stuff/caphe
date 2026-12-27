object Fixtures {
  def run(cmd: String): Unit = {
    Runtime.getRuntime().exec(cmd)
  }
}