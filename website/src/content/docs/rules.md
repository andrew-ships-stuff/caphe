---
title: Caphe Opengrep rules
description: Embedded offline rule pack, coverage, and upgrade guidance.
---

The ordinary and standalone Caphe binaries embed identical bytes for the reviewed `caphe:rules-core` pack. New workflow locks pin its content SHA-256 independently of the Opengrep engine version. Caphe verifies the pack bytes before running the pinned Opengrep 2.2.0 engine. The ordinary binary still needs an installed engine; the standalone binary embeds it.

Every rule is authored for Caphe under MIT, with a rationale, severity rationale, and positive and negative fixtures in the source repository. The pack does not include rules from the archived, Commons Clause restricted `opengrep/opengrep-rules` repository. A match is a scanner observation, not a confirmed exploit. Coverage is limited to the patterns and languages with real-engine fixtures in the [source rule catalog](https://github.com/andrew-ships-stuff/caphe/tree/main/rules).

Core pack 1.0.0 has 11 rules tested against 22 positive and negative fixture files with pinned Opengrep 2.2.0. The exact tested scope is Go shell command strings, concatenated SQL queries, and TLS verification bypass; Python shell subprocesses, `eval`, pickle deserialization, and request path joins into opened files; JavaScript `child_process.exec`, `eval`, and TLS verification bypass; and TypeScript TLS verification bypass. The optional infrastructure pack tests a Terraform `.tf` public SSH ingress and Dockerfile root user. An experimental pack tests Python PyYAML `UnsafeLoader`. Neither optional pack is in the default audit. Rust, JVM languages, C#, PHP, and OpenTofu `.tofu` files have no fixture-backed Caphe core SAST rule in this release.

Custom local rules and explicitly chosen remote presets remain available. New `v1alpha3` workflow locks can pin local files when you supply `rulesetDigest`. A remote preset such as `p/security-audit` may fetch rules at scan time; Caphe labels its rule content unpinned. Older `v1alpha2` locks fail with a recompile instruction, and `caphe:standalone-rules` requires explicit migration. To migrate, compare findings, set `ruleset: caphe:rules-core`, and recompile the workflow. Review scanner coverage even when an audit has zero findings; parser errors and failed scans do not count as clean coverage.
