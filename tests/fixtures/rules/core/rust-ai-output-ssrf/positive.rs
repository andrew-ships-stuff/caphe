async fn run(model_url: &str) {
    reqwest::get(model_url).await;
}
