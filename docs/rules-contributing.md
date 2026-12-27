# Contributing Caphe Opengrep rules

For a step-by-step agent handoff, see the [Opengrep rules creation guide](https://github.com/andrew-ships-stuff/caphe/blob/main/OPENGREP-RULES-CREATION-GUIDE.md).

Rule sources live one per file under `rules/`. The generated pack in `internal/rulepack/packs/` is deterministic and must be regenerated from those sources. Keep stable `caphe.*` IDs; record aliases when renaming an ID so existing suppressions and comparisons have a migration path.

For each new or changed rule, record the owner, MIT provenance, supported language and engine version, rationale, severity rationale, and positive and negative fixtures. Use original pattern text. Do not copy, translate, or bulk import `opengrep/opengrep-rules`: its archived rules carry Commons Clause restrictions. A third-party rule requires a per-file provenance, license, and redistribution review before consideration. The engine's separate LGPL-2.1 license does not license rule text.

Run `go test ./internal/rulepack` for structural and deterministic build checks. With the checksum-pinned Opengrep 2.2.0 executable installed, run:

```bash
CAPHE_TEST_OPENGREP_BIN=/path/to/opengrep go test ./internal/rulepack -run TestRealRuleFixtures -v
```

The real-engine gate requires exact positive findings, negative non-findings, and zero parse or scan errors. Review finding count and scan time against the tracked baseline before promoting an optional or experimental rule to `core`. Describe what a pattern proves; a risky construct without evidence of attacker control remains an observation. Keep secret scanning with Gitleaks, workflow security with Poutine and Zizmor, and dependency advisories with the dependency scanners.

The source tree, lock format, and default workflow are tracked in [Discussion #60](https://github.com/andrew-ships-stuff/caphe/discussions/60), [issue #65](https://github.com/andrew-ships-stuff/caphe/issues/65), and [issue #66](https://github.com/andrew-ships-stuff/caphe/issues/66). The [1.2.0 research notes](rule-research-1.2.md) and [1.3.0 AI research notes](rule-research-1.3.md) record the references and limits used to scope those original patterns. Changes to default behavior must update this documentation, `README.md`, and the site in the same pull request.
