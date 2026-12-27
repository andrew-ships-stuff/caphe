using System.Reflection;
class Fixture {
  void Run(byte[] modelOutput) {
    typeof(Fixture).Assembly.GetName();
  }
}
