# Temporal worker for a fixed local audit target

`caphe temporal worker` is an optional long-lived worker for a Temporal task
queue. It registers workflow type `caphe.audit.v1` and activity type
`caphe.audit.execute.v1`. The worker audits one operator-configured local
directory or ZIP with one trusted Caphe workflow. A Temporal caller cannot
choose a host path, workflow YAML, scanner arguments, AI settings, or output
directory through workflow input. Use a dedicated task queue for each target
and configuration; every worker polling a queue must have the same target and
workflow settings.

The activity writes a digest-verified JSON bundle under `--output-dir`. The
Temporal result contains only status, bundle filename and digest, workflow
digest, finding count, and coverage completeness. It does not put findings,
source code, raw scanner output, or model text in Temporal history. Local AI is
disabled for this worker. A zero-finding result needs `coverageComplete: true`
before it can be interpreted as complete coverage for the selected workflow.

## Run locally

Start a Temporal development server, then start the worker in a separate
terminal. The Temporal CLI is installed separately; Caphe does not install or
start it.

```bash
temporal server start-dev
caphe temporal worker --target ./repository \
  --output-dir ./temporal-bundles \
  --task-queue caphe-audit \
  --concurrency 2 --task-concurrency 1
```

Start a run with no workflow input:

```bash
temporal workflow execute \
  --workflow-id caphe-audit-example-1 \
  --type caphe.audit.v1 \
  --task-queue caphe-audit
```

The returned `bundleFile` is a basename under `--output-dir`. Verify or render
it with `caphe report temporal-bundles/BUNDLE_FILE --format json`. Use a new
workflow ID for a new audit. Workflow IDs and result summaries are visible to
Temporal operators, so do not put secrets in IDs.

## Production connection and limits

The worker accepts plaintext Temporal gRPC only on loopback. For a remote
Temporal Service, use `--tls`; normal certificate and hostname validation stay
enabled. `--tls-ca-file` adds a private CA to system roots, and
`--tls-cert`/`--tls-key` provide a client identity when the service requires
mTLS. `--tls-server-name` sets the expected certificate name when the address
is not that name. Keep the private key outside the repository.

```bash
caphe temporal worker --address temporal.example.internal:7233 \
  --namespace security --task-queue caphe-repository-a \
  --target /srv/scans/repository-a --workflow caphe:default \
  --output-dir /srv/caphe/temporal-bundles \
  --tls --tls-ca-file /run/secrets/temporal-ca.pem \
  --tls-cert /run/secrets/temporal-client.pem \
  --tls-key /run/secrets/temporal-client.key \
  --concurrency 2 --task-concurrency 2 --timeout 1h
```

`--concurrency` bounds concurrent audit activities to 1–16 (default 2), and
`--task-concurrency` bounds scanner tasks within each audit to 1–32 (default
1). Size both against available CPU, RAM, and scanner subprocesses. The
activity heartbeats while running, has a 24-hour Temporal start/close bound,
and enforces the operator's shorter `--timeout` (up to 24 hours). Automatic
activity retries are disabled. If a worker dies, Temporal reports a heartbeat
or activity timeout; the operator can start a new workflow execution after
checking the local bundle and target snapshot. A repeated activity in the
same workflow run reuses only an existing digest-verified bundle; a corrupt
existing file fails closed.

The output directory must be outside a scanned directory. The worker stores
temporary scan state separately and removes it when the activity finishes.
Final bundles use a filename derived from the Workflow ID and Run ID, and are
published without overwriting an existing file. Store this output directory
durably and back it up according to the same retention policy as Temporal
history. Temporal does not persist the bundle bytes for Caphe.

This mode uses the ordinary Caphe scanner adapters. Host scanner subprocesses
still need an operator-provided filesystem, process, resource, and network
sandbox when targets are untrusted. A Temporal task queue is an orchestration
boundary, not a scanner sandbox. This mode does not replace the authenticated
Caphe cluster API or its tenant isolation and shared queue.

The integration pins `go.temporal.io/sdk` at `v1.53.0` in `go.mod`/`go.sum`
(module checksum `h1:Jhlp86xuTHurPGLRH9GPMerezqobdng56lCGl2Yc4ac=`).
Default tests use the SDK test environment and need no Temporal server. A
production smoke should connect to the actual namespace with TLS, execute
one workflow, verify the local bundle digest, stop and restart the worker,
and confirm task queue behavior before relying on this mode.

See [Temporal's worker guide](https://docs.temporal.io/develop/go/workers/run-worker-process)
and [CLI workflow reference](https://docs.temporal.io/cli/command-reference/workflow)
for service deployment and workflow start commands.
