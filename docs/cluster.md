# Cluster execution

`caphe cluster` runs the same compiled workflow and audit bundle as local execution behind an authenticated control plane and a horizontally scalable worker queue. It supports uploaded ZIP archives, pull-based Git acquisition at an immutable commit, and bounded text jobs.

## Submission contract

### Text jobs

Register `caphe:text-fast` or `caphe:text-deep` with `caphe cluster serve --workflow caphe:text-fast --network-enforced` in a deployment that actually enforces worker isolation. The fast workflow runs only the in-process text adapter; the deep workflow also runs optional Gitleaks. Custom registered workflows can select other scanners, but must include `scanner.text`. Configure the text adapter with `checks: secret,injection,pii` or a subset.

Authenticated clients submit bounded UTF-8 text and a registered workflow digest:

```http
POST /v1/text-jobs
Authorization: Bearer <tenant token>
Content-Type: application/json

{"workflowDigest":"sha256:...","text":"prompt or model output"}
```

The API returns `202` with a tenant-scoped job ID. Poll `GET /v1/jobs/{id}`, then fetch the redacted JSON bundle at `GET /v1/jobs/{id}/bundle`. The request is limited to 1 MiB of text. The queue stores a private ZIP snapshot containing `input.txt`; the worker removes it after a terminal result is durable. Audit scratch state is removed, and text bundles suppress source-bearing evidence and AI review. Shared filesystem snapshots and backups may still retain bytes outside Caphe's control. The API validates the workflow digest against registered locks and rejects request-supplied commands.

For a typical deployment with one registered workflow, the client can submit a local directory, ZIP, or HTTPS Git URL, wait for completion, download the verified bundle, and print its findings with one command:

```bash
caphe cluster audit ./repository --output caphe-audit.json
caphe cluster audit https://github.com/example/repository.git --output caphe-audit.json
caphe cluster audit ./repository --json --output caphe-audit.json
```

Use `--ref COMMIT_SHA` to pin a Git target. Without it, the client resolves the remote HEAD and sends that immutable commit to the API. The API must allow the Git host. If multiple workflows are registered, supply `--workflow-digest`. `--json` prints the verified bundle, including findings and coverage. A failed job returns an error; an incomplete audit remains a valid bundle with explicit scanner coverage.

The lower-level job commands remain available:

```text
caphe cluster submit \
  (--git URL --ref COMMIT_SHA | --archive FILE) \
  --workflow-digest SHA256 \
  [--cpu N] [--memory SIZE] [--timeout DURATION] \
  [--network disabled|restricted] [--wait] \
  [--idempotency-key KEY | --generate-idempotency-key]
```

`POST /v1/jobs` accepts an optional `Idempotency-Key` header (8–128 ASCII letters, digits, `.`, `_`, `~`, or `-`, beginning with a letter or digit). Keys are scoped to the authenticated tenant. A retry with the same key and validated request plus the same ZIP bytes returns the original job with `202`; changing the workflow, resource limits, source identity, or ZIP bytes returns `409`. Different tenants may use the same key independently. Without a key, every accepted submission creates a new job. The key is a retry token, not an exactly-once execution guarantee: stale worker leases may cause a job to run again.

For a request that could lose its response, use `--generate-idempotency-key` and save the key printed on stderr before submission. Retry with `--idempotency-key KEY` and the same request, then use `cluster get` and `cluster download` with the returned job ID. A ZIP retry must supply the same bytes. For Git retries, provide `--ref COMMIT_SHA`; resolving a moving HEAD again could select another commit and correctly conflict. For an immutable Git commit, the API reuses an accepted keyed job without fetching the commit again. A new intentional audit should use a new key. Keys expire when their completed jobs are pruned by the configured retention window; after that, reuse may create a new job.

The service enforces exactly one source, full 40- or 64-character Git commit IDs, pre-registered compiled workflow digests, Git host allowlists, compressed and expanded archive limits, file-count limits, resource admission ceilings, job timeouts, worker concurrency, report-size limits, tenant-scoped artifact access, and retention. Clients cannot upload scanner commands or AI settings. ZIPs with a single visible wrapper directory are unwrapped; hidden repository directories such as `.github/` are preserved so workflow-only snapshots remain scannable.

Git acquisition occurs in the control plane with a minimal environment and no credential-bearing URL. The resolved commit must exactly match the submitted SHA. The checkout is converted into a bounded ZIP snapshot before enqueueing, so workers never need Git or network access. Submodules are not fetched.

Workers use job-local temporary SQLite and raw artifact storage, persist only redacted normalized bundles and derived reports, and then delete temporary state. CPU inference is enabled by default and owned by the worker operator. One private runtime shares its loaded weights across concurrent jobs. Workers verify a pre-provisioned model in `--ai-model-cache` and never download weights. Missing or invalid weights prevent an AI-enabled worker from starting. Use `--ai=false` to run without inference. Model text remains a hypothesis and cannot control scanner execution or policy.

The cluster image includes the embedded runtime and default model weights. Compose and Helm select `/opt/caphe/models`. For host workers, run `caphe setup --install` first or provide a cache containing `<sha256 hex>.gguf`. Operators can set `--ai-model`, `--ai-model-digest`, `--ai-threads`, `--ai-parallel`, `--max-model-calls`, and `--max-inference-time`. Clients cannot set these options. Allocate memory for scanner processes, one model, and one context per inference slot; job CPU/memory requests still do not create per-job OS resource isolation.

Images pre-extract the embedded native runtime into `/opt/caphe/runtime`, with ownership for the non-root worker. Runtime bytes are checked against the embedded archive before use. This supports a read-only root filesystem without executing anything from the temporary scan workspace. The model download uses a Docker build cache and verifies its digest on reuse.

## CLI roles

Start a development control plane on loopback and register the bundled workflow:

```bash
caphe cluster serve --insecure-no-auth
```

The API health endpoint is `http://127.0.0.1:8787/healthz`; `/` is not a UI route. Start the separate workbench with `caphe ui` on `http://127.0.0.1:3000`. The worker command is `caphe cluster worker`, not a top-level `caphe worker`. Host workers need a shared `--root` with the API. The standalone executable extracts its embedded default model for an offline worker's first run and defaults to `caphe:standalone` when serving; the ordinary executable defaults to `caphe:default`.

The `--network-enforced` assertion means the surrounding runtime actually applies submitted network policy. Without it, the API can start but jobs fail the worker isolation check. Do not set it on an unrestricted host. Use the Compose or Kubernetes deployments below to run real jobs. Production service listeners require an authentication file:

```json
{"tokens":[{"tenant":"team-a","token":"a-random-token-of-at-least-32-characters"}]}
```

```bash
caphe cluster serve \
  --listen 0.0.0.0:8787 \
  --auth-file /run/secrets/caphe-auth.json \
  --workflow caphe:default \
  --git-host github.com \
  --network-enforced

caphe cluster worker --network-enforced --concurrency 1
caphe cluster workflows --endpoint https://caphe.example.internal
```

Submit and retrieve an audit:

```bash
export CAPHE_CLUSTER_ENDPOINT=https://caphe.example.internal
export CAPHE_CLUSTER_TOKEN='...'

caphe cluster submit --archive repository.zip \
  --workflow-digest sha256:... --cpu 1 --memory 1GiB --timeout 30m --wait

caphe cluster submit --git https://github.com/acme/repository.git \
  --ref 0123456789abcdef0123456789abcdef01234567 \
  --workflow-digest sha256:...

caphe cluster get job-...
caphe cluster download job-... --output caphe-audit.json
```

The client permits plaintext HTTP only for loopback endpoints so bearer tokens are not sent over remote cleartext connections. Remote use requires TLS at a reverse proxy/ingress or Caphe's opt-in native listener. For a private hop that Caphe owns, pass `--tls-cert` and `--tls-key` together to `caphe cluster serve`, and optionally to `caphe ui`; both listeners then require TLS 1.3. The CLI validates the certificate through the operating system trust store. `--tls-require-pq` limits the listener to X25519MLKEM768 and rejects classical-only clients; use it only after testing every browser and CLI client. Probe both compatible and classical clients with `caphe system tls-probe HOST:PORT` and `--classical-only`. Rotate the PEM pair by replacing the files and restarting the service. Roll back strict mode by removing only `--tls-require-pq`, preserving the certificate and TLS 1.3. The supplied AWS manifests still terminate TLS at ALB and use HTTP on the private backend unless separately configured.

The API writes a tenant-key reservation before the job snapshot and restores missing queue markers for durable queued jobs when it reopens the shared store. A worker also checks for missing markers once a minute; unkeyed jobs must be at least 30 seconds old before repair to avoid racing an active submission. A key currently being processed returns a retryable `503` if another API replica does not finish within five seconds. If a process dies while holding a key lock, that key remains unavailable until an operator verifies that the process has stopped and removes the stale directory under `key-locks/`; the API never steals a potentially live lock. The reservation and queue rely on atomic directory creation and rename on the shared filesystem. Local tests cover two store instances; EFS/RWX atomicity and crash behavior still require a deployment smoke test before production claims.

For tested local Swarm, Compose, and Minikube commands and deployment learnings, see [deployments.md](deployments.md). The installed `caphe ui` workbench supports authenticated run discovery, ZIP submissions, and investigation alongside the API and `caphe cluster` CLI.

## Docker Compose

Copy `deployments/docker/auth.example.json` to the ignored `deployments/docker/auth.json`, replace the token, then run:

```bash
docker compose -f deployments/docker/compose.yaml up --build --scale worker=3
```

The API binds only to host loopback. Workers use `network_mode: none`, a read-only root filesystem, dropped capabilities, a temporary workspace, and a shared named volume. The cluster image installs checksum-pinned Poutine, Syft, Grype, and Gitleaks; scanners absent from the image degrade to skipped tasks.

## Helm

The chart requires an existing Secret and a storage class that supports `ReadWriteMany` when sharing the queue across nodes. The single-node Minikube override uses `ReadWriteOnce`, which permits multiple pods on that node:

```bash
kubectl create secret generic caphe-auth \
  --from-file=auth.json=./deployments/docker/auth.json

helm upgrade --install caphe deployments/helm/caphe \
  --set auth.existingSecret=caphe-auth \
  --set image.repository=registry.example/caphe-cluster \
  --set image.tag=0.1.0-dev
```

The worker Deployment has a default-deny ingress and egress `NetworkPolicy`, no service-account token, a read-only root filesystem, and pod resource limits. The API Deployment alone performs allowlisted Git acquisition. Scale `worker.replicas`; renewable lease tokens provide at-least-once execution and stop a stale worker from publishing after its job is reclaimed.

## Current distributed boundary

This first implementation uses an atomic filesystem queue on a shared volume. It does not claim exactly-once execution, scanner-task fan-out, capability-aware placement, OIDC, encrypted storage, a `SecurityAudit` CRD, or object-store result persistence. CPU and memory requests are admitted against server policy and bounded by worker container resources; they are not dynamically assigned per job. A Kubernetes CRD/controller should be the next invocation layer after the job API and bundle schema stabilize.
