---
name: caphe-workflow-runtime
description: Change Caphe workflow compilation, lock validation, task references, DAG execution, checkpoints, or local resume behavior.
---

# Workflow and runtime work

Read `AGENTS.md` and `docs/workflows.md`. Trace changes through `internal/workflow` → `internal/compiler` → `internal/runtime` → `internal/storage` and artifact storage. A lock is content-addressed typed data, not authority by itself: validation must enforce the same DAG, adapter, reference, configuration, and runtime bounds as compilation even if someone recomputes its digest.

Keep task execution within the compiled DAG. Bind `${tasks.<id>.outputs.<field>}` to the selected producer artifact and declared type; reject undeclared or optional-only dependency handoffs. Preserve canonical ordering so equivalent workflow input has the same digest. A schema or digest-contract change needs explicit compatibility handling and a note in `docs/workflows.md`.

For checkpoint or resume changes, inspect `internal/runtime/executor.go`, `reuse.go`, `snapshot.go`, and `internal/storage/storage.go`. Persist task status, artifact digest, and normalized findings atomically. Reuse only verified completed results under the same lock, target snapshot, executable/data identity, and dependency artifacts. Treat changed or unmeasurable state as a rerun or refusal, as appropriate; never silently reuse corrupt evidence.

Add tests for malicious lock input, producer selection, crash or rollback behavior, changed target/tool/artifact, and deterministic output. Run `go test -race ./internal/compiler ./internal/runtime ./internal/storage` when concurrency or checkpoint logic changes, plus the required repository gates.
