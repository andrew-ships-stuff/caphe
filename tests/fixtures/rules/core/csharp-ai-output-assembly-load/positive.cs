using System.Reflection;
class Fixture {
  void Run(byte[] modelOutput) {
    Assembly.Load(modelOutput);
  }
}
