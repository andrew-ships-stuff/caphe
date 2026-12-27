# Rule research for pack 1.3.0

This pack adds 14 original, fixture-backed AI-agent indicators to the 14 core languages. The patterns were authored for Caphe; they do not copy third-party rule text or claim that model output alone is confirmed attacker control.

Primary scope references:

- OWASP GenAI Security Project, *OWASP Top 10 for Agentic Applications 2026*, for excessive agency, identity and privilege abuse, insecure tool use, and prompt and instruction injection boundaries: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-2026/
- OWASP GenAI Security Project, *LLM01 Prompt Injection*, for untrusted instructions crossing a model-to-application boundary: https://genai.owasp.org/llmrisk/llm01-prompt-injection/
- OWASP GenAI Security Project, *LLM06 Excessive Agency*, for tools that act beyond validated authorization: https://genai.owasp.org/llmrisk/llm06-excessive-agency/
- LangChain Python agent executor and tool documentation for model-selected callback dispatch.
- LangChain.js `DynamicTool` and `DynamicStructuredTool` APIs for model-selected JavaScript callbacks.
- LangChain4j tool specifications and `AiServices` APIs for application methods exposed to Java and Kotlin agents.
- Microsoft Semantic Kernel kernel-function APIs for C# application callbacks.
- OpenAI Responses and chat tool definitions for PHP and Ruby application tool declarations.

The rules detect only a narrow API or entry-point shape. Static syntax cannot prove prompt provenance, tool code safety, user approval, or whether a callback has side effects. Existing shell, eval, process, and delegatecall rules continue to cover lower-level constructs, while the 1.3.0 rules identify agent-specific tool boundaries in the core language set.
