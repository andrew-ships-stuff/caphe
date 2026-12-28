# Scanner adapters

An adapter owns discovery, configuration validation, argument construction, process timeout/cancellation, bounded output capture, JSON parsing, normalization, and provenance. Caphe never uses `sh -c` to launch scanners; executable and arguments are passed separately.

Implemented:

- Built-in text: `scanner.text` reads only `input.txt` from a bounded text snapshot and emits redacted secret, prompt-injection, and PII indicators. Its `checks` allowlist selects a subset; no external binary or network is needed.

- Opengrep: `scan --json --config RULESET .`; preserves the complete result object.
- Syft: `scan . -o cyclonedx-json|syft-json`; preserves the raw SBOM artifact and package count metadata.
- Grype: scans a dependency SBOM artifact where supplied and parses vulnerability matches without discarding the original match object.
- Gitleaks: JSON report mode with `--redact`; Caphe additionally removes secret/match/entropy fields from normalized properties.
- Poutine: analyzes local CI/CD workflows in quiet SARIF mode and parses its results while retaining the original SARIF artifact. Caphe's generated `.poutine.yml` disables Poutine's version check.
- Zizmor: audits local GitHub Actions workflows in offline SARIF mode. It is optional and is not part of `caphe:default` or the standalone bundle. Caphe keeps rule, severity, message, and location evidence while removing source snippets and code flows from the stored SARIF artifact.

External output is capped at 64 MiB per invocation and stderr at 1 MiB. Scanner artifacts are retained only after a successful parse; redaction is applied before storage for adapters whose output may contain sensitive source excerpts. The end-to-end workflow installs a checksum-verified, pinned Poutine release and scans the repository through the compiled executor.

The managed installers use checksum-pinned releases in a Caphe-owned cache directory, defaulting to `${XDG_CACHE_HOME:-$HOME/.cache}/caphe/bin` on macOS and Linux. They do not mutate system package state. Opengrep 2.2.0 is managed where a pinned binary is available. The default `caphe:rules-core` pack is embedded and needs no rule-registry access; an explicitly selected remote preset may still need network access. OPA, OSV-Scanner, and Kubescape have managed pins; Checkov must be installed independently and discovered on `PATH`. Actionlint is a repository/CI validation companion and is not exposed as a scanner adapter.

Run `caphe setup --install` to choose scanners interactively and install missing selected tools from checksum-pinned releases. For an explicit Zizmor workflow, run `caphe setup --tools zizmor --install --non-interactive --ai=false`; this saves a user-selected workflow and does not modify `caphe:default`. The managed Zizmor v1.33.1 release supports macOS and Linux on amd64/arm64 and Windows on amd64. On other platforms, install a compatible executable separately or leave the optional task skipped.

| Adapter | Configuration | Output normalized by Caphe |
| --- | --- | --- |
| `scanner.opa` | Required relative `policy` and `query`; optional relative `input` | OPA eval JSON values following the documented result object contract |
| `scanner.osv` | Optional boolean `offline` | OSV-Scanner v2 JSON vulnerabilities; finding exit code `1` is accepted |
| `scanner.checkov` | Optional `framework`; dangerous opt-in `includeSensitiveOutput` | Failed checks from single- or multi-framework JSON; source blocks and evaluated values are redacted by default |
| `scanner.kubescape` | Optional relative `useArtifactsFrom` directory | SARIF results from a local repository scan |
| `scanner.zizmor` | No configuration keys; fixed offline scan of the target directory | SARIF 2.1.0 findings, with zizmor severity and source location; source excerpts and code flows removed |

To add an adapter, implement `internal/adapters.Adapter`, use a fixed ID and contract version, strictly validate JSON configuration, construct typed arguments, retain safe scanner evidence, and register it in `DefaultRegistry`. Dynamic Go plugins are intentionally unsupported.
