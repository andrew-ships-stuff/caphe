---
name: caphe-cluster-worker
description: Change the Caphe cluster API, worker queues, leases, SQS, Temporal, Lambda, ECS, or shared-store deployment behavior.
---

# Cluster and worker work

Read `AGENTS.md`, `docs/cluster.md`, and the mode-specific guide (`docs/sqs.md`, `docs/aws-lambda.md`, or `docs/temporal.md`). Inspect `internal/cluster` first; `internal/sqsworker`, `internal/temporalworker`, and `internal/lambdahandler` build on its durable job and audit contracts.

Keep tenant authorization at the API boundary and verify tenant, job identity, workflow digest, and immutable source reference again in workers. Job messages carry references only, never tokens, source bytes, scanner commands, or model settings. Preserve at-least-once handling: claim with a lease fence, make terminal results durable, and only then acknowledge queue delivery. Bound worker, scanner, and batch concurrency; FIFO jobs require ordering. AI settings belong to the operator, and model text remains hypothesis-only.

Use fake queue clients and event records for default tests. Cover duplicate delivery, invalid scope, publish failure and keyed retry, stale lease, terminal replay, FIFO failure ordering, and cancellation. Deployment renderers should validate image digests, queue and resource settings, and IAM/network assumptions; keep live cloud checks separate from local tests. Update `docs/cluster.md`, mode-specific docs, `docs/cli.md`, and site claims for shipped behavior.

Before a production claim, test the intended shared filesystem's atomic operations and worker isolation with the actual account or cluster. Do not treat a local fake queue test as evidence that IAM, EFS, SQS visibility, or Lambda timeouts are configured correctly.
