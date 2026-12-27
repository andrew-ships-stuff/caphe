# Caphe Opengrep rules

This tree is the reviewed source for Caphe's offline Opengrep packs. Every rule is an original Caphe rule under the repository's MIT license. No rule text from the archived, Commons Clause restricted `opengrep/opengrep-rules` repository is used. The active Opengrep 2.2.0 engine is a separate pinned executable.

Each `core/`, `infrastructure/`, and `experimental/` YAML file contains exactly one rule, its rationale and severity rationale, supported engine, provenance, and positive and negative fixtures. Stable IDs begin with `caphe.`. Keep an old ID in `aliases.json` if a rename is unavoidable; a rename also requires a migration note because suppressions use IDs. Auto-fixes are disallowed.

`core` is the default high-signal pack. `go`, `python`, `javascript`, and `typescript` are subsets of core. `infrastructure` and `experimental` are opt-in. Core 1.3.0 has 96 rules and 192 positive/negative fixture files across the same 14 languages; its exact fixture-backed coverage is:

| Pack | Language | Tested observations |
| --- | --- | --- |
| core | Go | shell, SQL, TLS and redirect patterns; model-labeled SQL and HTTP destinations |
| core | Python | shell, pickle, eval, request path, SQL, TLS and temporary files; model output sinks, remote model code, unsafe checkpoint loading, LangChain/LangGraph serialization and Python REPL |
| core | JavaScript | TLS, child process, eval, Express, and DOM patterns; model-labeled dynamic functions, HTML, and HTTP destinations |
| core | TypeScript | TLS and Angular trust bypasses; model-labeled Angular HTML trust bypass |
| core | Java | command, SQL, crypto, deserialization, XML and TLS patterns; model-labeled SQL and URI construction |
| core | Kotlin | command, crypto, deserialization and XML patterns; model-labeled script evaluation |
| core | Scala | command, crypto and XML patterns; model-labeled SQL |
| core | Rust | shell, TLS and permissions; model-labeled paths and HTTP destinations |
| core | C | shell, format strings and temporary filenames; model-labeled dynamic library loading |
| core | C++ | shell, format strings and temporary filenames; model-labeled dynamic library loading |
| core | C# | deserialization, XML, crypto, SQL and HTML patterns; model-labeled assembly loading, raw HTML and HTTP destinations |
| core | PHP | eval, shell, include, deserialization, SQL and request patterns; model-labeled include and HTML output |
| core | Ruby | eval, subprocess, Rails HTML and redirect patterns; model-labeled file loading and HTML trust |
| core | Solidity | `tx.origin` authorization and model-labeled `delegatecall` data |
| infrastructure | Terraform | public SSH and RDP ingress, public datastore/cache ports, public S3 canned ACLs, unencrypted RDS and EBS |
| infrastructure | Dockerfile | explicit `USER root`, curl-piped-to-shell build steps, remote `ADD` |
| infrastructure | Kubernetes YAML | `privileged` containers, host PID/network namespaces |
| experimental | Python | unsafe YAML loaders, trusted tar extraction, weak hashes |
| experimental | Go, JavaScript | weak hashes |
| experimental | C, C++ | unbounded string copies |
| experimental | Lua, VB, OCaml, Clojure, Crystal, R, bash | shell and command-execution indicators, `eval`, pipe-to-shell, dynamic loading, deserialization, request file read, remote code sourcing, disabled curl verification |
| experimental | Ruby | `YAML.load` |
| experimental | PHP, Solidity | direct request output, unchecked balance subtraction |

In the pinned engine the `javascript` language also parses `.ts` files, so JavaScript rules apply to TypeScript sources; `typescript` rules apply only to `.ts`. The engine maps no language to OpenTofu `.tofu` files, so Terraform rules apply to `.tf` and `.hcl` only.

The 30 AI-focused additions are original and fixture-backed across all 14 core languages. Most source indicators depend on model/agent-related variable names; they are not cross-function taint analysis and do not prove that a value came from an AI service. The [1.3.0 research notes](../docs/rule-research-1.3.md) map coverage to current OWASP GenAI guidance and selected framework advisories, and list important risks that static syntax cannot detect.

C++ rules exclude `.c` paths. This avoids duplicate C and C++ findings on platforms where the engine also classifies C files as C++ source.

Patterns identify constructs that merit review. They do not generally establish attacker control or a working exploit. The Terraform patterns cover individual AWS resource shapes; the Dockerfile patterns do not distinguish build and final stages; individual TLS patterns cover one option each. Other languages and APIs are outside this tested coverage.

Run `go run ./scripts/build-rulepacks` from the repository root after editing a rule. The builder sorts sources, validates one rule per file, metadata and fixtures, rejects duplicate IDs, then emits canonical packs and SHA-256 identities into `internal/rulepack/packs/`. `go run ./scripts/build-rulepacks --check` fails if generated bytes differ. The generator and embedded manifest pin Opengrep 2.2.0 and pack version 1.3.0. Update the pack version when rule behavior changes.

Run exact positive and negative fixtures using the pinned real engine:

```sh
bash scripts/install-tools.sh --tools opengrep
CAPHE_TEST_OPENGREP_BIN="${XDG_CACHE_HOME:-$HOME/.cache}/caphe/bin/opengrep" go test ./internal/rulepack -run 'TestRealRuleFixtures|TestRealRegressionBaseline' -v
```

The Caphe-authored synthetic regression corpus in `tests/fixtures/rules/regression/` is MIT-licensed and fixed at four files and six core findings. On an Apple Silicon macOS host with Opengrep 2.2.0, one baseline run took 0.19 seconds wall clock and reached 90,505,216 bytes maximum resident memory. These are reference observations, not cross-platform performance guarantees. The regression test enforces exact finding IDs and count and a generous 30-second runtime ceiling. It rejects engine errors, skipped rules, and incomplete scanned-file counts. The corpus is small; it does not measure false-positive rates on production repositories.

Add a new rule by writing a source file and original fixtures, then run the pinned engine tests and review the generated pack diff. Record noisy but useful rules in an opt-in pack. Do not import third-party rules without an explicit per-file provenance, license, and redistribution review in Discussion #60 and a corresponding notice.
