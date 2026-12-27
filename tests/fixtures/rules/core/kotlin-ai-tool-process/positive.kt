fun runTool(modelType: KClass<*>, tools: List<Any>) {
    AiServices.builder(modelType).tools(tools).build()
}
