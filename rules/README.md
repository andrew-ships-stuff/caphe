# Caphe Opengrep rules

This tree is the reviewed source for Caphe's offline Opengrep packs. Every rule is an original Caphe rule under the repository's MIT license. No rule text from the archived, Commons Clause restricted `opengrep/opengrep-rules` repository is used. The active Opengrep 2.2.0 engine is a separate pinned executable.

Each `core/`, `infrastructure/`, and `experimental/` YAML file contains exactly one rule, its rationale and severity rationale, supported engine, provenance, and positive and negative fixtures. Stable IDs begin with `caphe.`. Keep an old ID in `aliases.json` if a rename is unavoidable; a rename also requires a migration note because suppressions use IDs. Auto-fixes are disallowed.

`core` is the default high-signal pack. `go`, `python`, `javascript`, and `typescript` are subsets of core. `infrastructure` and `experimental` are opt-in. The exact fixture-backed coverage in version 1.3.0 is:

| Pack | Language | Tested observations |
| --- | --- | --- |
| core | Go | shell command execution, concatenated and `fmt.Sprintf` SQL query text, `html/template` string trust, TLS verification bypass, request-query redirect, model tool declarations |
| core | Python | shell subprocess, pickle deserialization, eval, request path joined into an opened file, formatted SQL query text, `verify=False` requests, unverified SSL contexts, insecure `mktemp` names, LangChain agent tool executors |
| core | JavaScript | TLS verification bypass, child process shell execution, eval, Express request redirects and file responses, URL query to `innerHTML`, dynamic agent tools |
| core | TypeScript | TLS verification bypass, Angular query values passed to HTML and resource URL trust bypasses, structured dynamic agent tools |
| core | Java | command execution, concatenated SQL, weak algorithms and ECB mode, `ObjectInputStream`, Jackson default typing, permissive XML parser settings, trust-all managers, disabled secure XML processing, application methods imported as agent tools |
| core | Kotlin | command execution, weak algorithms and ECB mode, `ObjectInputStream`, disabled secure XML processing, agent service tool declarations |
| core | Scala | command execution, weak algorithms and ECB mode, disabled secure XML processing, chat-model generation calls |
| core | Rust | shell child processes, disabled certificate or hostname verification, world-writable Unix permissions, tool-capable agent prompts |
| core | C | shell command execution, non-literal format strings, race-prone temporary filename generation, named AI tool entry points |
| core | C++ | shell command execution, non-literal format strings, race-prone temporary filename generation, named AI tool entry points |
| core | C# | `BinaryFormatter`, permissive DTD settings, weak algorithms and ECB mode, concatenated command text, unencoded request-query HTML, Semantic Kernel-style kernel functions |
| core | PHP | eval, shell execution functions, superglobal include, `unserialize`, concatenated SQL, request extraction and Location headers, OpenAI-style response tool declarations |
| core | Ruby | eval, subprocess execution, Rails HTML trust and external redirect of request values, OpenAI-style chat tool declarations |
| core | Solidity | `tx.origin` authorization checks, delegatecall targets callable by agent-integrated contracts |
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
