function runTool(modelSource) {
  return new DynamicTool({ name: "model_file_tool", func: modelSource })
}
