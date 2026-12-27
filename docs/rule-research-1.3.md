# AI application rule research for pack 1.3.0

This research informed 30 original AI-focused rules added to the default core pack. It reviews current primary guidance and selected framework advisories as of 2026-12-27. Caphe's pattern text and fixtures were authored independently; no third-party rule text was copied, translated, or imported. These rules report syntactic observations, not proof of AI dataflow, attacker control, or exploitability.

## Guidance reviewed

The active [OWASP GenAI LLM Top 10 source](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2026/final) publishes the 2026 categories, including Prompt Injection (LLM01), Excessive Agency (LLM03), Supply Chain (LLM04), Data and Model Poisoning (LLM05), Unbounded Consumption (LLM06), Hidden Context Exposure (LLM08), Vector and Embedding Weaknesses (LLM09), and Improper Output Handling (LLM10). Its [Prompt Injection guidance](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM01_PromptInjection.md) explains why instruction/data separation cannot be reliably established by simple syntax patterns. Its [Excessive Agency guidance](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM03_ExcessiveAgency.md) recommends limiting tool functionality, permissions, and autonomy. Its [Improper Output Handling guidance](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/blob/main/2026/final/LLM10_ImproperOutputHandling.md) describes code execution, HTML, SQL, file paths, and SSRF as downstream risks.

The 2026 OWASP guidance supersedes the older [OWASP Top 10 for LLM Applications 2025](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10/tree/main/2025). The newer taxonomy separates prompt injection, excessive agency, and unsafe downstream output, so the rules are organized around observable sinks and risky framework options rather than attempting to identify malicious prompt text.

## Advisory evidence

| Advisory | Observed risk | Rule-pack relevance and limit |
| --- | --- | --- |
| [CVE-2025-68664 / GHSA-c67j-w6g6-q2cm](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm) | LangChain serialization injection in `dumps`/`dumpd` and deserialization paths could expose environment secrets or instantiate approved classes when untrusted serialized structures were accepted. | `caphe.python.ai.langchain-secrets-from-env` flags the explicit `secrets_from_env=True` option. It does not infer a vulnerable package version or prove that serialized data is attacker-controlled; use dependency scanning and review every deserialization boundary. |
| [CVE-2025-64439 / GHSA-wwqv-p2pp-99h5](https://github.com/langchain-ai/langgraph/security/advisories/GHSA-wwqv-p2pp-99h5) | Before `langgraph-checkpoint` 3.0.0, crafted JSON-mode checkpoint payloads could reach unsafe custom-object deserialization in `JsonPlusSerializer`. | `caphe.python.ai.langgraph-checkpoint-serializer` is an informational use indicator. It deliberately does not claim that a current or patched installation is vulnerable. Check the resolved dependency version and whether untrusted state can be persisted or loaded. |
| [CVE-2025-2828 / GHSA-h5gc-rm8j-5gpr](https://github.com/advisories/GHSA-h5gc-rm8j-5gpr) | LangChain Community's RequestsToolkit allowed requests to local addresses in affected versions, creating SSRF risk. | The Python, JavaScript, Go, Java, Rust, and C# URL rules flag model/agent-named values at common request construction sites. They do not model DNS rebinding, redirects, validation helpers, or toolkit versions. |
| [CVE-2025-8709 / GHSA-4h97-wpxp-3757](https://github.com/advisories/GHSA-4h97-wpxp-3757) | LangGraph's SQLite store concatenated filter operators into SQL in affected versions. | The Go, Java, and Scala rules flag model/agent-named SQL strings passed as complete statements. They do not detect this library's version-specific filter construction; dependency scanning and upstream patches remain necessary. |
| [GHSA-4pqj-3c56-5fqq](https://github.com/openclaw/openclaw/security/advisories/GHSA-4pqj-3c56-5fqq) | OpenClaw documented provider-credential overrides from workspace dotenv files across a trust boundary. | This reinforces environment and workspace separation as an agent security concern; the Caphe source patterns do not prove configuration precedence or credential exposure. |
| [GHSA-crg9-c62w-j2p5](https://github.com/openclaw/openclaw/security/advisories/GHSA-crg9-c62w-j2p5) | OpenClaw documented a race between sandbox path validation and filesystem mutation. | The Rust and other path/sink rules can flag suspicious model-named paths, but cannot prove or rule out a TOCTOU race. |

This is a selected advisory review, not a complete or continuously updated CVE catalog. Package versions and vulnerability ranges belong to the dependency scanners; the static rules do not replace them.

## What the rules cover

The 30 additions span every language already fixture-backed in core: Go, Python, JavaScript, TypeScript, Java, Kotlin, Scala, Rust, C, C++, C#, PHP, Ruby, and Solidity. They cover model/agent-labeled values at code or script execution, SQL, HTML trust bypasses, HTTP destination, filesystem, dynamic library or assembly loading, PHP/Ruby file loading, Solidity `delegatecall`, and explicit Python model/agent settings for remote model code, pickle checkpoint loading, LangChain environment-secret deserialization, LangGraph checkpoint serializers, and Python REPL tools.

Most source-oriented patterns use identifiers containing terms such as `model`, `llm`, `completion`, `generated`, or `agent` as a deliberately narrow heuristic. Renaming a variable can evade such a rule, and unrelated identifiers can match. The rules do not implement cross-function taint tracking and do not claim that the value came from an AI service. A nearby safe API or literal value is covered by each negative fixture.

## Explicit non-coverage

Static syntax rules cannot determine whether a prompt is vulnerable to direct or indirect prompt injection, whether a user is authorized for a retrieved vector, whether a model leaks hidden context, whether training data was poisoned, whether generated output is factually correct, or whether a request/token budget is sufficient. Nor can they generally prove human approval, per-user delegated identity, least privilege, rate limits, sandbox strength, or correct tenant isolation. These concerns need threat modeling, runtime policy, tests, and operational controls. A clean Opengrep scan is not evidence that an AI system is safe.

Run the pinned engine against all positive and negative fixtures with:

```sh
CAPHE_TEST_OPENGREP_BIN=/path/to/opengrep go test ./internal/rulepack -run 'TestRealRuleFixtures|TestRealRegressionBaseline' -count=1 -v
```
