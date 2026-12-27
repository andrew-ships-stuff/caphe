function runTool(modelSource: string): unknown {
  return new DynamicStructuredTool({ name: "model_file_tool", schema: {}, func: modelSource })
}
