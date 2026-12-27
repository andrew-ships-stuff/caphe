async fn run_tool(agent: &Agent, prompt: &str) {
    let _ = agent.prompt(prompt).await;
}
