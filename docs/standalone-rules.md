# Standalone Opengrep rules

The standalone archive embeds the Caphe-authored `caphe-owned/v2` rule pack from `internal/standalone/payload/rules.yaml`. `ASSET_MANIFEST.json` records the exact file SHA-256. The rules run locally through the pinned Opengrep 2.2.0 executable. They are a small set of indicators, not comprehensive language security coverage. A match calls for review of the data path and context; it is not proof of exploitability.

| Rule ID | Language | Indicator | Limitation |
| --- | --- | --- | --- |
| `caphe.go.shell-command` | Go | `exec.Command("sh", "-c", command)` | Does not prove the command string is attacker controlled; other shells and wrappers are outside this pattern. |
| `caphe.go.tls-verification-disabled` | Go | `tls.Config` with `InsecureSkipVerify: true` | Does not inspect custom certificate verification callbacks or whether the config is used. |
| `caphe.python.shell-command` | Python | `subprocess.run` with `shell=True` | Does not prove the command string is attacker controlled; other subprocess entry points are outside this pattern. |
| `caphe.javascript.tls-verification-disabled` | JavaScript | `rejectUnauthorized: false` | Can match an unused object; other TLS APIs and TypeScript are outside this tested pattern. |

All four rules were authored for Caphe in this repository, are distributed under Caphe's MIT license, and contain no copied upstream rule text. Positive and negative examples for each rule are in `tests/fixtures/standalone-rules/`. Run the real-engine check with a verified Opengrep 2.2.0 binary:

```bash
CAPHE_TEST_OPENGREP_BIN=/path/to/opengrep go test ./scripts/embed-standalone -run TestStandaloneRulePack -v
```

The Go test requires the pinned version, rejects engine errors, checks every expected finding, and rejects any finding in the negative fixtures. The regular binary's `caphe:default` workflow uses a separate upstream ruleset and has a different coverage profile.
