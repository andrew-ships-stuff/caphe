class Fixture {
  async Task Run(HttpClient client, string modelUrl) {
    await client.GetAsync("https://api.example.test/items");
  }
}
