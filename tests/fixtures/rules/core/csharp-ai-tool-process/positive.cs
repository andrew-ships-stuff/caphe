class AgentTool {
    void Run(object method) {
        KernelFunctionFactory.CreateFromMethod(method, "model_file_tool");
    }
}
