class Fixture {
  object Render(string modelOutput) {
    return Html.Encode(modelOutput);
  }
}
