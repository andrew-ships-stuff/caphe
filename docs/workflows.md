# Workflows and lockfiles

## Workflow document

The supported API is `caphe.dev/v1alpha1`, kind `SecurityWorkflow`, with a `repository` target and a non-empty task list. Task IDs and `metadata.name` must match `^[a-z][a-z0-9_-]{0,63}$`. `uses` must resolve to a statically registered adapter; dynamic plugin loading is intentionally unsupported.

`caphe:standalone` is available only in the separately built macOS/Linux standalone executable. It uses the five default scanners and the same reviewed `caphe:rules-core` pack as the ordinary `caphe:default` workflow. Its `network: disabled` policy is recorded in the workflow but is not an OS-enforced network sandbox. Explicit remote registry presets remain available in custom workflows.

New `v1alpha3` locks record `rulePack` reference, status, version, SHA-256 digest, rule count, and engine version. A local rule file can be pinned by supplying an explicit `rulesetDigest`; without it, its identity is marked unpinned. Explicit remote presets (`p/`, `r/`, `s/`, URL, or `auto`) are marked unpinned and cannot claim rule-content reproducibility. Existing `v1alpha2` locks fail with instructions to recompile; `caphe:standalone-rules` requires migration to `caphe:rules-core`. Neither is silently substituted. To migrate, compare the selected rules and findings, then recompile the workflow with `ruleset: caphe:rules-core`.

Compilation sorts tasks and dependency lists, pins adapter contract versions, records external-version detection requirements, and hashes canonical JSON with the digest field blank. Timestamps are not part of the lock. `caphe validate` recomputes the hash and rejects adapter-version drift.

```yaml
apiVersion: caphe.dev/v1alpha1
kind: SecurityWorkflow
metadata: {name: local-demo, version: "1.0.0"}
spec:
  target: {type: repository}
  policies:
    network: restricted
    executeGeneratedCode: false
    allowActiveTesting: false
  defaults:            # optional; merged under per-task runtime settings
    timeoutSeconds: 300
  tasks:
    - id: sast
      uses: scanner.opengrep
      with: {ruleset: .caphe/security.yaml}
      optional: true
    - id: normalize
      uses: core.normalize
      needs: [sast]
      optionalNeeds: [sast]
```

Task fields: `id`, `uses`, `needs`, `optionalNeeds`, `optional`, `with`, `runtime` (timeout/retries/backoff), `resources`. Scanner-specific accepted fields are intentionally narrow; inspect the examples and [adapters.md](adapters.md).

Compilation enforces:

- Arbitrary executable/command configuration keys (any key containing `command` or `executable`, case-insensitive), control characters, unknown adapter settings, missing dependencies, cycles, negative resources, retries over five, and timeouts over one hour are rejected.
- Dependency lists and tasks are sorted into canonical order; `optionalNeeds` must also appear in `needs`.
- Task outputs may be referenced as `${tasks.<id>.outputs.<field>}`. The reference must be the entire value, the producer must be a required dependency, and the consumer key and output type must match. The current artifact binding is `scanner.grype`'s `input` from `scanner.syft`'s `sbom`; a missing required producer blocks the consumer.
- External tool versions for `scanner.*` tasks are recorded as `detected-and-recorded-at-execution` rather than pinned inside the lock.

Each adapter also carries a small typed I/O contract recorded in the lock (for example `scanner.syft` outputs `sbom`, `scanner.grype` consumes an `sbom_artifact` input, `core.correlate` maps normalized findings to an `evidence` graph).

## Bundled workflows

Workflows resolve as a file path or `caphe:<name>` against the embedded bundle in `internal/workflow/bundled/`:

| Reference | Metadata | Tasks |
| --- | --- | --- |
| `caphe:default` | `baseline-appsec` 1.0.0 | `sast` (Opengrep, embedded `caphe:rules-core` pack), `sbom` (Syft, CycloneDX JSON), `dependencies` (Grype — `needs: [sbom]`, consuming `${tasks.sbom.outputs.sbom}`), `secrets` (Gitleaks), `git-workflows` (Poutine) — all `optional` — then `core.normalize` and `core.correlate`. Defaults: 300s task timeout, no retries. Missing scanners degrade to `skipped` tasks and the audit reports `incomplete` coverage. |
| `caphe:text-fast` | `text-fast` 1.0.0 | Built-in `scanner.text` with secret, injection, and PII indicators, then normalize. |
| `caphe:text-deep` | `text-deep` 1.0.0 | Built-in text checks plus optional Gitleaks, then normalize. Missing Gitleaks degrades to skipped coverage. |
| `caphe:demo-local` | `local-demo` 1.0.0 | required `sast` (Opengrep) + `sbom` (Syft), then normalize/correlate. Its Opengrep rule is stored with the target, so the demo fetches no ruleset. |
| `caphe:git-security` | `git-workflow-security` 1.0.0 | required `git-workflows` (Poutine), then normalize/correlate. Used by the GitHub CI template in [github-ci.md](github-ci.md). |

`caphe setup` writes a generated `selected-local-audit` workflow to `<data-dir>/workflows/selected.yaml` from the scanners you choose; later `caphe audit` runs use it unless `--workflow` overrides. `caphe workflows list` shows bundled and cwd-relative `workflows/*.yaml` definitions.

## Lockfiles

`caphe compile WORKFLOW -o lock.json` emits the canonical lock (`caphe.dev/lock/v1alpha3`), and `caphe validate lock.json` revalidates it. Recompile older `v1alpha1` or `v1alpha2` locks; earlier schemas did not pin the embedded rule content.

- `schemaVersion`, workflow metadata, target, policies, and canonical task order.
- Per task: adapter ID, pinned `adapterVersion`, sorted `needs`/`optionalNeeds`, `optional`, `with`, runtime policy (default timeout 300s, maximum 3600s; retries 0–5; backoff default 250ms), resources, external-version recording, and I/O schemas.
- Gate records: `security` and `syntax` are `passed` after compilation; `execution` and `accuracy` are explicitly `not_evaluated` (see [compiled-ai.md](compiled-ai.md)).
- `policyVersion: builtin-v1` and the compiler version.
- `digest`: SHA-256 over the canonical JSON with the digest field blank, prefixed `sha256:`. Timestamps are not part of the lock, so identical inputs produce identical digests.

`caphe validate` rejects schema drift, digest mismatch, duplicate task IDs, unapproved adapters, adapter contract-version drift, and a rehashed lock that does not pass the compiler's current configuration, DAG, reference, and runtime gates. A lock compiled against an older adapter or compiler contract must be recompiled. Cluster submission accepts only pre-registered compiled workflow digests — clients cannot submit ad hoc scanner commands.

## Execution

Task status and its normalized findings are committed in one SQLite transaction after the raw artifact is written. An orphaned artifact is not a completed task. `caphe workflow run LOCKFILE --target DIR --resume EXECUTION_ID` resumes a named local execution. It first verifies the same lock and a bounded snapshot of target paths, file modes, symlink targets, and file bytes. File hashes use at most eight goroutines, and the digest joins them in path order. The executor checks the target again after all tasks and invalidates the checkpoint if it changed during execution. A changed or unmeasurable target refuses resume; a snapshot-format change between Caphe builds also requires a new execution. A succeeded Syft or Gitleaks task is reused only when its executable bytes and dependency artifact identities still match and its cached artifact passes SHA-256 verification. Core tasks can be reused under the same target/dependency checks. Other scanners, including Grype with its independently changing vulnerability database and Opengrep with potentially external rules, rerun conservatively. Failed, skipped, and running tasks rerun. The manifest marks reused tasks and counts new attempts on rerun. Keep the state directory outside the target so state writes do not change the target snapshot. Raw identical artifacts deduplicate by digest. See [architecture.md](architecture.md) for DAG scheduling semantics and [cli.md](cli.md) for the command surface.

Run only one resume process per execution ID at a time. The current checkpoint store does not fence concurrent resumes of the same execution.
When multiple task IDs emit the same normalized finding ID, the global findings row is owned by the last writer. Task-scoped finding reload on resume may then omit that finding for an earlier task; [issue #54](https://github.com/andrew-ships-stuff/caphe/issues/54) tracks separate task ownership while retaining global report deduplication.
