# Audit command

`caphe audit` is the primary local workflow. The target defaults to the current directory, so these are equivalent:

```bash
caphe audit
caphe audit .
```

A directory at any depth is a valid target. ZIP archives are extracted into a private temporary workspace before scanners run; absolute paths, parent traversal, symlinks, excessive entry counts, and archives over the extraction limit are rejected. ZIPs with a single visible wrapper directory are unwrapped; hidden repository directories such as `.github/` are preserved so workflow-only snapshots remain scannable. HTTPS Git URLs are resolved to an immutable commit, fetched into a temporary checkout, bounded by the same file and size limits, and removed after the audit. The resolved commit is recorded in the bundle target.

```bash
caphe audit path/to/nested/repository
caphe audit repository.zip
caphe audit https://github.com/example/repository.git
caphe audit https://github.com/example/repository.git --ref 0123456789abcdef0123456789abcdef01234567
```

The default outputs are `caphe-audit.json`, `caphe-audit.sarif`, `caphe-audit.md`, and `caphe-audit.html`. Pass an empty value to skip an output. The HTML report is self-contained and works offline. It supports text, severity, and scanner filters and displays scanner coverage so skipped tools are not mistaken for a clean audit. CVE identifiers link to the NIST National Vulnerability Database and CWE identifiers link to MITRE when the viewer chooses to follow them.

## The bundle

`caphe-audit.json` is the canonical artifact (`caphe.dev/audit/bundle/v1alpha1`); HTML, Markdown, and SARIF are views derived from it. Its main fields:

| Field | Meaning |
| --- | --- |
| `status`, `coverage` | run status and scanner coverage: `complete` requires at least one succeeded scanner and zero unavailable or failed scanner tasks. A scanner skipped because its optional tool is absent lands in `unavailable`; a failed scanner or one blocked by a failed dependency lands in `failed`. Either makes the audit `incomplete` while retaining all available evidence. `coverage.scanners` records each selected scanner's outcome, inferred availability, observed tool version (or `unknown`), configured ruleset, finding count, and failure reason. For the embedded core pack it also records reference, status, version, digest, rule count, and pinned engine version. External unpinned rule content and vulnerability data remain explicitly unverified. |
| `tasks` | per-task runtime results (status, findings, duration, errors) |
| `findings`, `metrics` | normalized findings plus counts by severity, by tool, and model calls |
| `groups` | deterministic, deduplicated remediation groups (package@version → fix versions, collapsed rule+location occurrences, tallied advisories with NVD/GitHub/OSV/Opengrep-registry links) |
| `recommendations`, `dedup`, `synthesis` | copyable agent fix prompts, optional local-LLM duplicate-group **hypotheses** (never auto-merged), and an optional repository risk summary — all hypothesis-labeled |
| `ai` | inference metadata: status, enabled, model + digest, endpoint, call count, prompt/completion tokens, duration, reviewed/unreviewed findings, dedup groups reviewed, errors |
| `observationScope` | fixed statement that findings are scanner observations in the current snapshot and exploitability is not verified |
| `digest` | SHA-256 over the canonical bundle JSON with the digest field blank (`sha256:…`) |

Reading a bundle back is strict: unknown fields, trailing content, an unsupported schema version, a missing digest, or a digest mismatch are all rejected.

Human-readable audit progress lists the selected scanners before execution. A successful scanner with zero findings means it reported no findings in this snapshot; it does not establish broad language, ruleset, or dependency coverage. A missing optional scanner is skipped, while a scanner error (including expired Grype data or unavailable Opengrep rules) remains failed. In both cases, the audit coverage is incomplete. For a stale standalone Grype database, run `caphe-standalone tools db-update` when network access is available; for a regular installation, run `caphe doctor --fix` or `grype db update`.

An existing bundle can be validated by its embedded digest and rendered again:

```bash
caphe report caphe-audit.json --format html --output posture.html
caphe report caphe-audit.json --format sarif --output posture.sarif
```

The bundle is the canonical artifact. HTML, Markdown, and SARIF are views derived from it.

## Offline boundary

Caphe itself does not require a remote service, and HTML rendering makes no background requests. Individual scanners and scanner configuration can still introduce network access. The ordinary `caphe:default` and separate `caphe:standalone` workflows use the same embedded `caphe:rules-core` pack. The standalone binary additionally bundles scanner executables, model, and a dated Grype database. SAST coverage is limited to the fixture-backed rules; see [standalone-rules.md](standalone-rules.md) for exact scope. Grype retains its five-day database age validation; an old snapshot can make the dependency task incomplete. Run `caphe-standalone tools db-update` to explicitly fetch a fresh database when network access is available. Custom workflows and explicit model URLs can still request network resources.

## Related

- Full flag reference: [cli.md](cli.md#caphe-audit-target)
- Inference defaults and budgets: [inference.md](inference.md)
- Coverage and failure semantics: [security.md](security.md)
- The same bundle produced by the cluster service: [cluster.md](cluster.md)
