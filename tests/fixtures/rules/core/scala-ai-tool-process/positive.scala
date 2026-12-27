object AgentTool {
  def run(model: ChatLanguageModel, prompt: String): Unit =
    model.generate(prompt)
}
