package fixture

type llmClient struct{}

var llms llmClient

func (llmClient) GenerateContent(ctx any, messages []any, opts ...any) {}

func (llmClient) WithTools(tools []any) any {
	return tools
}

func runTool(ctx any, messages []any, tools []any) {
	llms.GenerateContent(ctx, messages, llms.WithTools(tools))
}
