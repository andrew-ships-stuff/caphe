# Caphe Opengrep rules

Ordinary and standalone binaries embed the same reviewed `caphe:rules-core` bytes from `internal/rulepack/packs/core.yaml`. The standalone `ASSET_MANIFEST.json` records its version, SHA-256, rule count, and pinned Opengrep engine version. At execution Caphe checks the embedded or extracted bytes against the workflow lock before starting Opengrep. The scanner runs the rules locally with Opengrep 2.2.0; it needs no rule registry access. A rule match is an observation requiring review of the data path and context, not proof of exploitability.

Version 1.1.0 of the core pack has **48** rules with exact positive and negative findings in **96** fixture files under pinned Opengrep 2.2.0. Its tested scope is:

| Language | Fixture-backed indicators | Core rule IDs |
| --- | --- | --- |
| Go | Shell command string, concatenated SQL query text, `fmt.Sprintf` query text, string marked as trusted HTML, disabled TLS verification | `caphe.go.shell-command`, `caphe.go.sql.query-concat`, `caphe.go.sql.query-sprintf`, `caphe.go.injection.template-html`, `caphe.go.tls-verification-disabled` |
| Python | Shell subprocess, `eval`, pickle deserialization, a request path joined into an opened file, formatted SQL query text, `verify=False` request, unverified SSL context, insecure temporary file name | `caphe.python.shell-command`, `caphe.python.injection.eval`, `caphe.python.deserialization.pickle-loads`, `caphe.python.path-traversal.request-path-join-open`, `caphe.python.sql.query-format`, `caphe.python.tls.request-verify-false`, `caphe.python.tls.unverified-ssl-context`, `caphe.python.tempfile.insecure-mktemp` |
| JavaScript | `child_process.exec`, shell `spawn` and `execSync`, `eval`, disabled TLS verification | `caphe.javascript.injection.child-process-exec`, `caphe.javascript.injection.shell-spawn`, `caphe.javascript.injection.eval`, `caphe.javascript.tls-verification-disabled` |
| TypeScript | Disabled TLS verification | `caphe.typescript.tls-verification-disabled` |
| Java | Command execution, concatenated SQL, weak algorithms and ECB mode, native deserialization, Jackson default typing, permissive XML parser settings, trust-all trust manager | `caphe.java.injection.command-exec`, `caphe.java.sql.query-concat`, `caphe.java.crypto.weak-algorithm`, `caphe.java.deserialization.object-input-stream`, `caphe.java.deserialization.default-typing`, `caphe.java.xml.xxe-configuration`, `caphe.java.tls.trust-all-managers` |
| Kotlin | Command execution, weak algorithms and ECB mode, native deserialization | `caphe.kotlin.injection.command-exec`, `caphe.kotlin.crypto.weak-algorithm`, `caphe.kotlin.deserialization.object-input-stream` |
| Scala | Command execution, weak algorithms and ECB mode | `caphe.scala.injection.command-exec`, `caphe.scala.crypto.weak-algorithm` |
| Rust | Shell child process, disabled certificate or hostname verification | `caphe.rust.injection.command-shell`, `caphe.rust.tls.cert-verification-disabled` |
| C | Shell command execution, non-literal format string | `caphe.c.injection.system-call`, `caphe.c.injection.format-string` |
| C++ | Shell command execution, non-literal format string | `caphe.cpp.injection.system-call`, `caphe.cpp.injection.format-string` |
| C# | BinaryFormatter deserialization, permissive DTD setting, weak algorithms and ECB mode, concatenated command text | `caphe.csharp.deserialization.binary-formatter`, `caphe.csharp.xml.xxe-dtd`, `caphe.csharp.crypto.weak-algorithm`, `caphe.csharp.sql.command-text-concat` |
| PHP | `eval`, shell execution functions, superglobal include, `unserialize`, concatenated SQL | `caphe.php.injection.eval`, `caphe.php.injection.system-exec`, `caphe.php.injection.include-superglobal`, `caphe.php.deserialization.unserialize`, `caphe.php.sql.query-concat` |
| Ruby | `eval`, subprocess execution | `caphe.ruby.injection.eval`, `caphe.ruby.injection.system-call` |
| Solidity | `tx.origin` authorization check | `caphe.solidity.auth.tx-origin` |

In the pinned engine the `javascript` language also parses `.ts` files, so JavaScript rules apply to TypeScript sources as well; `typescript` rules apply only to `.ts`. The optional `infrastructure` pack (11 rules) has tested Terraform (`.tf` and `.hcl`) public SSH and RDP ingress, public datastore/cache ports, public S3 canned ACLs, unencrypted RDS instances and EBS volumes, Dockerfile root user, curl-piped-to-shell build steps, remote `ADD`, and YAML `privileged` and host-namespace container settings. The optional `experimental` pack (15 rules) has tested Python PyYAML `UnsafeLoader` and weak hashes, Go and JavaScript weak hashes, C and C++ unbounded string copies, and shell, command-execution, `eval`, and YAML-load indicators for Lua, Visual Basic, OCaml, Clojure, Crystal, R, Ruby, and bash. Neither optional pack is selected by the default workflow.

The pinned Opengrep 2.2.0 engine maps no language to OpenTofu `.tofu` files, so `.tofu` files are not scanned; the Terraform rules apply to `.tf` and `.hcl`. Languages evaluated but without fixture-backed rules in this version: Swift, Dart, Julia, Vue, Hack, Scheme, and Lisp (no high-confidence narrow pattern, or unreliable engine matching), and Erlang (unsupported by the engine). These patterns do not establish attacker control or prove an exploit. In particular, a TLS option may be unused, and a shell, `eval`, or deserialization input may be trusted.

Version 1.1.0 is additive over 1.0.0: no rule ID changed and no existing rule was modified, so existing suppressions remain valid. Audits will report more finding types because the default core pack is larger; workflow locks pin the pack version and digest, so recompile a workflow to move a lock onto 1.1.0 and review the finding delta.

Each authored rule lives in one file under `rules/`, with its rationale, severity rationale, language, MIT provenance, and positive and negative fixtures. The deterministic pack builder produces `core` and optional packs. The old `caphe:standalone-rules` reference and old `v1alpha2` workflow locks fail with migration instructions; recompile the workflow and review finding changes. Custom local rule files can be content-pinned with `rulesetDigest` in new locks. Explicit remote presets remain available, with unpinned content identified in audit evidence.

All bundled rules are original Caphe work under MIT. No rules were copied or translated from the archived Commons Clause restricted `opengrep/opengrep-rules` repository. The active Opengrep engine remains an upstream dependency, pinned separately from the pack. This decision and maintenance history are tracked in [Discussion #60](https://github.com/andrew-ships-stuff/caphe/discussions/60) and [issues #65](https://github.com/andrew-ships-stuff/caphe/issues/65) and [#66](https://github.com/andrew-ships-stuff/caphe/issues/66).

Run the real-engine fixture check with a verified Opengrep 2.2.0 binary:

```bash
CAPHE_TEST_OPENGREP_BIN=/path/to/opengrep go test ./internal/rulepack -run TestRealRuleFixtures -v
```

The test requires the pinned engine, exact expected IDs, paths and line ranges for positive findings, no findings in negative fixtures, and no parser or scan errors. CI runs it on macOS, Linux, and Windows amd64 using checksum-pinned engine assets. Unsupported languages have no implied SAST coverage.
