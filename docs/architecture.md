# Architecture

Caphe separates compilation from execution. YAML is parsed into typed Go structures, checked against the static adapter registry and policy limits, normalized into a canonical task order, and hashed without timestamps. The resulting JSON lock is data rather than generated executable code.

```text
workflow YAML -> security/syntax gates -> canonical lock + digest
                                             |
                                             v
target -> fixed DAG scheduler -> adapters -> raw artifacts
                                  |             |
                                  v             v
                              findings -> SQLite evidence graph -> reports
```

## Code map

`cmd/caphe` is a thin entry point; everything else lives under `internal/`:

| Package | Responsibility |
| --- | --- |
| `cli` | Cobra commands, terminal/JSON presentation, state-directory resolution, progress narration |
| `workflow` | workflow YAML parsing and the embedded `caphe:` bundle filesystem |
| `compiler` | canonical lock plan, security/syntax gates, SHA-256 digest, lock validation |
| `runtime` | fixed DAG executor: dependency ordering, concurrency, retries, budgets, cancellation |
| `adapters` | typed scanner adapters: discovery, config allowlists, argument arrays, bounded capture, parsing, normalization |
| `source` | target preparation: directory or ZIP extraction with unsafe-entry rejection and single-wrapper unwrapping |
| `artifacts` | content-addressed raw scanner output store (SHA-256 paths) |
| `storage` | SQLite evidence store: executions, task results, findings, graph nodes/edges |
| `evidence`, `findings` | typed evidence and finding models; deterministic grouping and remediation identities |
| `audit` | hero pipeline: aggregate → correlate → optional AI review → digest-pinned bundle; coverage and remediation plans |
| `reporting` | JSON, SARIF 2.1.0, HTML, and Markdown renderers |
| `inference` | llama.cpp provider, model cache/digest verification, prompts, schemas, invariant validators, budgets |
| `native` | embedded, checksum-pinned llama.cpp runtime distribution for release binaries |
| `hardware` | CPU/memory/disk inspection and conservative model recommendations |
| `cluster` | authenticated control plane, filesystem job queue, renewable-lease workers |
| `workbench` | embedded web UI and same-origin cluster API proxy |
| `githubreview` | untrusted PR review artifacts, validation, trusted publishing, annotations |
| `benchmark` | deterministic normalization benchmark harness |
| `project` | missing-file repository security configuration (`.poutine.yml`, Dependabot) |

Release builds (`make build-release`) embed the native runtime via `scripts/embed-runtime`; the pinned llama.cpp version and per-platform asset digests live in `internal/native/runtime.go` and must stay in sync with `scripts/install-tools.sh`.

## Execution semantics

The executor alone chooses runnable tasks from declared dependencies. Ready tasks are sorted by task ID before dispatch; concurrency can alter wall-clock ordering but not dependencies or normalized task order. Required dependency failure causes deterministic skipping. Dependencies named in `optionalNeeds` may fail without preventing the consumer. An `optionalNeed` must also appear in `needs`.

Raw scanner output is stored under SHA-256 content paths. SQLite stores executions, task results, findings, and graph nodes/edges. Finding-to-file joins use exact scanner locations and retain provenance; similarity is not used as proof. Scanner observations, derived relationships, hypotheses, and verification results are separate conceptual classes. The current database materializes scanner observations and exact source-file references; broader package/image/RBAC correlation is planned.

## Evidence store

SQLite (pure-Go driver, WAL mode, foreign keys on) holds schema-versioned tables for executions, task runs, findings, graph nodes, graph edges, and an AI response cache. The full finding JSON is the source of truth; scalar columns are query projections. `caphe findings list` reads the latest execution, `caphe findings explain` reads the most recent occurrence of one finding, and `caphe graph query` returns a finding node with every incident edge and the related nodes.

Each persisted finding becomes a `confirmed` graph node. Findings with a location also create a `SourceFile` node (identity derived from the path's SHA-256) and a `REFERENCES` edge whose provenance records the exact-scanner-location method and the artifact digest. AI output is stored separately as a `hypothesized` node with a `SUPPORTS` edge carrying its cache key and validation schema — never merged into scanner observations.

## Trust boundaries

Trust boundaries are the workflow input, scanned repository, external scanner process, optional inference server, artifact store, and local database. Model output never enters the scheduler or executable argument construction path. Workflows and repositories are untrusted: the compiler allowlists adapter IDs and configuration fields, rejects command/executable overrides, and hashes the final lock; runtime commands use argument arrays, never a shell. [security.md](security.md) lists the full model and its limitations, and [compiled-ai.md](compiled-ai.md) explains why probabilistic output cannot control repeated orchestration.
