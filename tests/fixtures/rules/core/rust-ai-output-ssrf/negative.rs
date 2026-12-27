async fn run() {
    reqwest::get("https://api.example.test/items").await;
}
