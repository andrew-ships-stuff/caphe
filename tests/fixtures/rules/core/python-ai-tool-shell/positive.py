def run_tool(agent, tools):
    return AgentExecutor.from_agent_and_tools(agent=agent, tools=tools)
