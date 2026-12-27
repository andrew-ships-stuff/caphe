# Caphe Opengrep rules

Ordinary and standalone binaries embed the same reviewed `caphe:rules-core` bytes from `internal/rulepack/packs/core.yaml`. The standalone `ASSET_MANIFEST.json` records its version, SHA-256, rule count, and pinned Opengrep engine version. At execution Caphe checks the embedded or extracted bytes against the workflow lock before starting Opengrep. The scanner runs the rules locally with Opengrep 2.2.0; it needs no rule registry access. A rule match is an observation requiring review of the data path and context, not proof of exploitability.

Version 1.0.0 of the core pack has **11** rules with exact positive and negative findings in **22** fixture files under pinned Opengrep 2.2.0. Its tested scope is:

| Language | Fixture-backed indicators | Core rule IDs |
| --- | --- | --- |
| Go | Shell command string, concatenated SQL query text, disabled TLS verification | `caphe.go.shell-command`, `caphe.go.sql.query-concat`, `caphe.go.tls-verification-disabled` |
| Python | Shell subprocess, `eval`, pickle deserialization, a request path joined into an opened file | `caphe.python.shell-command`, `caphe.python.injection.eval`, `caphe.python.deserialization.pickle-loads`, `caphe.python.path-traversal.request-path-join-open` |
| JavaScript | `child_process.exec`, `eval`, disabled TLS verification | `caphe.javascript.injection.child-process-exec`, `caphe.javascript.injection.eval`, `caphe.javascript.tls-verification-disabled` |
| TypeScript | Disabled TLS verification | `caphe.typescript.tls-verification-disabled` |

The optional `infrastructure` pack has tested Terraform (`.tf`) public SSH ingress and Dockerfile root-user indicators. The `experimental` pack has a tested Python PyYAML `UnsafeLoader` indicator. Neither optional pack is selected by the default workflow. There are no fixture-backed Caphe core SAST rules for Rust, JVM languages, C#, PHP, or OpenTofu `.tofu` files in this version. These patterns do not establish attacker control or prove an exploit. In particular, a TLS option may be unused, and a shell, `eval`, or deserialization input may be trusted.

Each authored rule lives in one file under `rules/`, with its rationale, severity rationale, language, MIT provenance, and positive and negative fixtures. The deterministic pack builder produces `core` and optional packs. The old `caphe:standalone-rules` reference and old `v1alpha2` workflow locks fail with migration instructions; recompile the workflow and review finding changes. Custom local rule files can be content-pinned with `rulesetDigest` in new locks. Explicit remote presets remain available, with unpinned content identified in audit evidence.

All bundled rules are original Caphe work under MIT. No rules were copied or translated from the archived Commons Clause restricted `opengrep/opengrep-rules` repository. The active Opengrep engine remains an upstream dependency, pinned separately from the pack. This decision and maintenance history are tracked in [Discussion #60](https://github.com/andrew-ships-stuff/caphe/discussions/60) and [issues #65](https://github.com/andrew-ships-stuff/caphe/issues/65) and [#66](https://github.com/andrew-ships-stuff/caphe/issues/66).

Run the real-engine fixture check with a verified Opengrep 2.2.0 binary:

```bash
CAPHE_TEST_OPENGREP_BIN=/path/to/opengrep go test ./internal/rulepack -run TestRealRuleFixtures -v
```

The test requires the pinned engine, exact expected IDs, paths and line ranges for positive findings, no findings in negative fixtures, and no parser or scan errors. CI runs it on macOS, Linux, and Windows amd64 using checksum-pinned engine assets. Unsupported languages have no implied SAST coverage.
