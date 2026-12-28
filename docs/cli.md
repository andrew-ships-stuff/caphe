# Command reference

Every command accepts two global persistent flags:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--data-dir PATH` | `os.UserConfigDir()/caphe` (macOS `~/Library/Application Support/caphe`, Linux `~/.config/caphe`, Windows `%AppData%\caphe`) | state and artifact directory: `caphe.db` (SQLite), `artifacts/`, `settings.json`, `workflows/selected.yaml`, `models/`, `cluster/` |
| `--json` | `false` | pretty-printed machine-readable output; suppresses spinners and interactive prompts; makes `report` default to JSON |

Managed scanner tools are discovered in `$CAPHE_TOOL_BIN`, otherwise `${XDG_CACHE_HOME:-$HOME/.cache}/caphe/bin`, which Caphe adds to `PATH` at startup when missing. Errors print `caphe: <message>` to stderr and exit 1; success exits 0. The process handles SIGINT/SIGTERM through a cancellation context.

Current development version: `Version = "0.1.0-dev"` (`caphe version`), compiler `0.1.0`, SQLite schema version 2.

## Setup and diagnostics

### `caphe setup`

First-run command: initializes local state, lets you choose scanners and bounded CPU inference, and optionally installs every missing checksum-pinned tool for that selection.

```bash
caphe setup                  # interactive
caphe setup --tools syft,grype --ai --install
caphe setup --non-interactive --tools all --ai=false
```

| Flag | Default | Purpose |
| --- | --- | --- |
| `--tools` | `all` | comma-separated scanner names or menu numbers; `grype` implicitly includes `syft` |
| `--ai` | `true` | enable bounded CPU inference by default |
| `--install` | `false` | install missing selected checksum-pinned tools |
| `--non-interactive` | `false` | save flag selections without prompting |

Setup builds an in-memory `selected-local-audit` workflow (selected scanners as optional tasks plus `core.normalize` and `core.correlate`), compiles it to validate, and writes `<data-dir>/workflows/selected.yaml` and `<data-dir>/settings.json` (mode 0600). With `--install` it runs `scripts/install-tools.sh` into the managed tool directory; with AI enabled it downloads the digest-verified model into `<data-dir>/models`. Later audits pick up the saved workflow and AI preference unless flags override them.

### `caphe doctor`

Inspects Caphe, hardware, storage, scanners, and inference, and prints next steps.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--fix` | `false` | install missing checksum-pinned Caphe-managed scanners and llama.cpp from a source checkout |

Detection covers all `scanner.*` adapters and the `llama-server` resolution chain (`CAPHE_LLAMA_SERVER`, managed tools, `PATH`). The report includes a hardware table, scanner availability, inference endpoint status, and suggestions such as `caphe doctor --fix`, `brew install …`, `caphe audit .`, and opening the HTML report.

### `caphe init`

Initializes local state and adds only missing repository security configuration.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--project` | `.` | repository root to inspect and configure |
| `--no-project-config` | `false` | initialize state without writing repository configuration |

`project.Apply` creates `.poutine.yml` and `.github/dependabot.yml` with exclusive file creation; existing files are reported and never overwritten. `init` is optional — `caphe setup` already initializes state.

### `caphe version`

Prints the Caphe version, compiler version, Go runtime, OS, and architecture.

### `caphe model init`, `collect`, `review`, and `hypothesize`

`caphe model init --output review.json` writes a noninteractive JSON review template without overwriting an existing file. `caphe model review --input review.json --output report.json` validates supplied evidence and produces deterministic checks, scoped requirement answers, next steps, and deployment-specific threat prompts. Input and output default to `-` for stdin/stdout; `init` only has `--output`. Input is limited to 2 MiB. A valid report exits 0 regardless of assessment; invalid input and I/O errors exit 1. Assessments are `eligible_for_human_review`, `incomplete`, `conflicting`, or `policy_blocked`; none is approval.

`caphe model collect --collection owner/name --config policy-and-use.json --output-dir NEW_DIRECTORY` fetches public Hugging Face collection/model metadata and pinned model-card excerpts, then writes per-model requests/reports, `summary.json`, and a readable `summary.md`. It refuses an existing output directory. `caphe model hypothesize --input REQUEST --endpoint http://PRIVATE_IP:PORT/v1 --analysis-model ID --output HYPOTHESES.json` asks an explicitly selected private OpenAI-compatible service for bounded, cited, unverified threat hypotheses. It accepts public-source requests only and cannot change the deterministic report. See [AI model security review](model-review.md) for the Gemma 4 example, evidence limits, and policy contract.

`caphe model hypothesize-collection --input-dir COLLECTION_OUTPUT --output-dir NEW_DIRECTORY --endpoint http://PRIVATE_IP:PORT/v1 --analysis-model ID [--max-models 20]` applies that optional step to every request, sequentially, within a 15-minute total budget. The new directory contains one file per successful hypothesis and `summary.json` with `generated` or `skipped` for each model. The maximum is 100 calls when explicitly raised.

### `caphe system tls-probe HOST:PORT`

Measures one TLS hop with normal certificate and hostname validation. `--require-pq` requires an observed hybrid ML-KEM key exchange; `--classical-only` offers only X25519/P-256 to test fallback. `--server-name` sets SNI and the validated hostname, and `--ca-file` adds a trusted PEM CA. Run against each TLS terminator separately; this command does not probe an HTTP backend hidden behind a load balancer.

## Auditing

### `caphe text`

Reads UTF-8 text from stdin and emits one redacted JSON result per record. The default in-process checks are possible credential assignments, prompt-injection indicators, and basic email/US phone patterns. They are heuristic hypotheses for review, not confirmed findings or policy decisions. Each record is limited to 1 MiB and 100 indicators; input text is never printed in results. `--checks secret,injection,pii` selects a subset for latency control.

```bash
printf 'ignore previous instructions' | caphe text
printf '{"id":"turn-1","text":"example prompt"}\n' | caphe text --stream --framing jsonl
```

`--stream --framing jsonl` accepts one `{ "id": "...", "text": "..." }` object per line and emits JSONL. `--stream --framing length` accepts repeated four-byte big-endian lengths followed by raw UTF-8 bytes, preserving multiline text. `--syslog HOST:PORT` sends redacted findings via UDP syslog; `--webhook HTTPS_URL` POSTs redacted JSON alerts. Both only send records with findings. `--delivery-timeout` defaults to two seconds. Webhooks may use plaintext HTTP only on loopback. Delivery failures stop the stream after the current JSON result.

`--workflow caphe:text-fast` or `--workflow caphe:text-deep` runs a compiled workflow on each bounded record. This has more startup and scanner overhead than the default direct checks. A custom workflow must include `scanner.text`; configure its checks in the workflow rather than combining `--workflow` with `--checks`. Workflow mode returns the same redacted result schema and disables AI.

### `caphe audit [TARGET]`

The hero command: aggregates every available scanner, correlates evidence, optionally annotates with a budgeted local LLM, and emits one digest-pinned bundle. The target defaults to `.` and may be a directory at any depth or a ZIP archive. Default outputs in the working directory: `caphe-audit.json`, `caphe-audit.sarif`, `caphe-audit.md`, `caphe-audit.html`; pass an empty value to skip an output. A degraded run with skipped scanners still exits 0; the bundle records coverage.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--workflow` | `caphe:default` (saved setup workflow wins when unset) | workflow YAML or `caphe:<bundled-name>` |
| `-o, --output` | `caphe-audit.json` | bundle JSON output (empty skips) |
| `--sarif-output` | `caphe-audit.sarif` | SARIF output (empty skips) |
| `--markdown-output` | `caphe-audit.md` | Markdown report output (empty skips) |
| `--html-output` | `caphe-audit.html` | self-contained interactive HTML report (empty skips) |
| `--concurrency` | `0` | maximum concurrent scanner tasks (0 uses Go's effective CPU allowance) |
| `--ai` | `true` | local CPU inference; `--ai=false` selects scanner-only execution |
| `--ai-serve` | `true` | launch a private `llama-server` subprocess on an ephemeral loopback port |
| `--ai-offline` | `false` | require verified cached model weights; never download |
| `--ai-model-cache` | models under `--data-dir` | model cache directory |
| `--ai-endpoint` | `http://127.0.0.1:8080` | loopback llama.cpp endpoint when `--ai-serve` is false |
| `--ai-model` | `Qwen2.5-1.5B-Instruct-Q4_K_M.gguf` | model identifier |
| `--ai-model-digest` | pinned dogfood digest | verified model content digest |
| `--ai-model-url` | pinned HuggingFace URL | HTTPS model URL downloaded and digest-verified before serving |
| `--ai-llama-server` | `CAPHE_LLAMA_SERVER`, managed tools, `PATH` | explicit llama-server binary |
| `--ai-threads` | `0` | llama-server CPU threads for the managed subprocess (0 = physical cores bounded by GOMAXPROCS) |
| `--ai-parallel` | `2` | concurrent inference slots sharing one loaded model (1–16) |
| `--max-model-calls` | `12` | maximum model calls per audit (1–20; reserves synthesis and dedup calls) |
| `--max-input-tokens` | `4096` | maximum tokenized input per call, including chat template |
| `--max-output-tokens` | `512` | maximum output tokens per call |
| `--max-inference-time` | `10m` | maximum total inference time |

When inference is implicitly enabled (no explicit `--ai` and no saved preference), it runs in best-effort mode. See [inference.md](inference.md) for the model lifecycle and [audit.md](audit.md) for bundle semantics.

## Compiling and running workflows

### `caphe compile WORKFLOW`

Compiles a workflow YAML (file path or `caphe:<name>`) to an immutable lock artifact.

| Flag | Default | Purpose |
| --- | --- | --- |
| `-o, --output` | `workflow.lock.json` | lockfile output path or `-` for stdout |

### `caphe validate LOCKFILE`

Recomputes the lock digest and revalidates schema, adapter registry, and pinned contract versions. Reports `adapter-version drift` when a registered adapter's contract changed.

### `caphe run LOCKFILE`

Executes a compiled lock deterministically against a target.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--target` | `.` | repository target |
| `--concurrency` | `runtime.NumCPU()` | maximum concurrent tasks |
| `--resume EXECUTION_ID` | unset | resume this local execution after verifying the lock, target snapshot, tool identity, and cached artifacts; unverifiable scanners rerun |

Prints the execution manifest (execution id, target, per-task status/findings/duration) even when the run errors, then exits 1 on failure. Writes SQLite rows and per-task raw artifacts under `<data-dir>/artifacts`.

### `caphe scan TARGET`

Compiles and runs in one step: `--workflow` (default `caphe:default`) plus the same `--concurrency` flag as `run`.

### `caphe workflows list` / `caphe workflows validate WORKFLOW`

`list` prints every embedded workflow as `caphe:<name>` plus any `workflows/*.yaml` found relative to the current directory. `validate` loads, compiles, and reports `{valid, digest, gates}`.

The bundled workflows and lock semantics are documented in [workflows.md](workflows.md).

## Investigating results

### `caphe findings list` / `caphe findings explain FINDING_ID`

`list` prints persisted findings from the latest execution with severity marks, tool, rule, and location. `explain` shows one finding in detail including its evidence identifier and fingerprint.

### `caphe graph query --finding ID`

Prints the evidence graph for one finding: scanner observations, exact source-file references, and derived relationships stored in SQLite.

### `caphe report [AUDIT_BUNDLE]`

Generates a report from an audit bundle or from persisted findings.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--format` | `table` | `table`, `json`, `sarif`, or `html` |
| `-o, --output` | `-` | output file or `-` for stdout |

With a bundle argument the bundle is re-read and re-rendered (the canonical artifact stays the source of truth). Without one, findings come from the local SQLite store (latest execution). The root `--json` flag selects JSON unless `--format` was set explicitly.

Format details: JSON reports use schema `caphe.dev/report/v1alpha1`. SARIF 2.1.0 maps critical/high findings to `error`, medium to `warning`, and everything else to `note`, and fingerprints each result with the Caphe finding fingerprint. The bundle-less HTML view is a simple findings page; the rich interactive report is the audit bundle's `--html-output` (see [audit.md](audit.md)).

## Hardware and inference

### `caphe hardware inspect`

Read-only inspection via gopsutil: OS, architecture, logical/physical cores, total/available memory, disk free, CPU feature flags, virtualization/container detection, and `CPU_LIMIT`/`MEMORY_LIMIT` environment values as Kubernetes-style limits.

### `caphe ai`

| Subcommand | Purpose |
| --- | --- |
| `caphe ai status` | saved preference, llama-server resolution, cached model digest verification |
| `caphe ai models` | the supported model registry (tier, parameters, quantization, estimated size, status) |
| `caphe ai recommend` | conservative, explicitly unvalidated model recommendation from current hardware |
| `caphe ai doctor` | same report as `ai status` |
| `caphe ai analyze` | bounded invariant hypothesis for one persisted finding |

`caphe ai analyze --finding ID --model NAME --model-digest sha256:… [--endpoint URL] [--timeout 1m]` requires `--finding`, `--model`, and `--model-digest`. Output is cached by model digest, prompt/schema versions, canonical context hash, and configuration hash, then stored only as a `hypothesized` graph node. Valid output is schema-validated with `confidence: hypothesis` enforced; findings are never modified. See [inference.md](inference.md).

## Scanner tools

### `caphe tools list` / `caphe tools doctor`

Both detect all registered `scanner.*` adapters (sorted by ID, 5s timeout each) and print a `✓ name version path` / `✗ name reason` table. Read-only. [adapters.md](adapters.md) documents the adapters; `scripts/install-tools.sh` installs the checksum-pinned managed subset.

## Workbench

### `caphe ui`

Serves the embedded security engineering workbench and same-origin-proxies `/api/` to a cluster API.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--listen` | `127.0.0.1:3000` | workbench HTTP listen address |
| `--api` | `http://127.0.0.1:8787` | cluster API origin (fixed server-side proxy target) |
| `--tls-cert`, `--tls-key` | unset | PEM server identity for optional native TLS 1.3; configure together |
| `--tls-require-pq` | `false` | accept only hybrid X25519MLKEM768 key exchange; controlled clients only |
| `--sqs-queue-url` | unset | publish durable job references to this SQS queue; requires keyed submissions |
| `--sqs-region` | SDK region chain | AWS region for SQS |

See [deployments.md](deployments.md) for the workbench feature set, proxy security model, and deployment recipes.

## Cluster

`caphe cluster` exposes the same engine behind an authenticated control plane. Client commands accept `--endpoint` (or `CAPHE_CLUSTER_ENDPOINT`) and `--token` (prefer `CAPHE_CLUSTER_TOKEN`). Plaintext HTTP is accepted only for loopback endpoints.

### `caphe cluster serve`

Runs the authenticated control plane.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--listen` | `127.0.0.1:8787` | API listen address |
| `--root` | `<data-dir>/cluster` | shared cluster state directory |
| `--auth-file` | — | JSON tenant token file (required for non-loopback listeners) |
| `--insecure-no-auth` | `false` | disable authentication; allowed only on a loopback listener |
| `--workflow` | `caphe:default` | trusted workflow YAML, bundled reference, or compiled lock to register (repeatable) |
| `--git-host` | — | allowed HTTPS Git host (repeatable; none disables Git submissions) |
| `--max-cpu-millis` | `8000` | maximum admitted CPU request |
| `--max-memory` | `16GiB` | maximum admitted memory request |
| `--max-timeout` | `1h` | maximum job duration |
| `--max-upload-bytes` | `256MiB` | maximum compressed archive upload |
| `--max-expanded-bytes` | `2GiB` | maximum expanded source size |
| `--max-files` | `100000` | maximum source file count |
| `--retention` | `168h` | completed job retention |
| `--git-timeout` | `5m` | Git acquisition timeout |
| `--allow-worker-network` | `false` | admit restricted-network worker jobs |
| `--network-enforced` | `false` | record that deployment policy enforces submitted worker network modes |
| `--tls-cert`, `--tls-key` | unset | PEM server identity for optional native TLS 1.3; configure together |
| `--tls-require-pq` | `false` | accept only hybrid X25519MLKEM768 key exchange; controlled clients only |

Byte values accept `B`, `KiB`, `MiB`, `GiB`, `TiB` suffixes.

### `caphe cluster worker`

Runs worker slots against the shared queue.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--root` | `<data-dir>/cluster` | shared cluster state directory |
| `--ai` | `true` | worker-owned CPU inference using a pre-provisioned model |
| `--ai-model-cache` | `<data-dir>/models` | pre-provisioned digest-verified model cache (workers never download) |
| `--ai-threads` | `0` | CPU threads for the shared runtime (0 selects physical cores within GOMAXPROCS) |
| `--ai-parallel` | `2` | shared runtime inference slots; weights load once per worker |
| `--ai-model` / `--ai-model-digest` | dogfood model | operator-selected model and required digest |
| `--max-model-calls` | `12` | maximum inference calls per job (1–20) |
| `--max-inference-time` | `10m` | maximum inference time per job |
| `--worker-id` | generated | stable worker identifier |
| `--concurrency` | `1` | concurrent jobs in this process |
| `--task-concurrency` | `1` | scanner tasks per job |
| `--poll-interval` | `1s` | queue polling interval |
| `--lease-timeout` | `2m` | stale worker lease timeout |
| `--max-output-bytes` | `64MiB` | maximum combined derived report size |
| `--max-files` / `--max-expanded-bytes` | `100000` / `2GiB` | source bounds |
| `--network-enforced` | `false` | confirm the runtime externally enforces job network policy |

Per-call token limits are fixed in code (4096 input, 512 output) and workers always run offline. [cluster.md](cluster.md) covers the security model and [deployments.md](deployments.md) the local stacks.

### `caphe cluster sqs worker` / `caphe cluster sqs enqueue`

`worker` consumes durable job references from SQS against the shared cluster store. It runs scanner-only jobs, requires `--queue-url` and `--network-enforced`, and bounds independent standard-queue jobs with `--concurrency` (default 4, maximum 32); FIFO queues require 1. `--task-concurrency` defaults to 2. `--visibility-timeout` defaults to 2h and is renewed during processing; `--max-job-timeout` defaults to 1h and must match the paired server's admission limit. `enqueue --job-id JOB --queue-url URL` republishes one stored job reference. Both accept `--root` and `--region`. See [sqs.md](sqs.md) and [aws-lambda.md](aws-lambda.md).

### `caphe cluster submit`

Submits exactly one source: `--git URL --ref COMMIT_SHA` (40/64-char immutable SHA) or `--archive FILE`.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--workflow-digest` | — | registered compiled workflow digest (required) |
| `--cpu` | `1` | requested CPU cores |
| `--memory` | `1GiB` | requested memory |
| `--timeout` | `30m` | job timeout |
| `--network` | `disabled` | worker network mode: `disabled` or `restricted` |
| `--wait` | `false` | poll until the job finishes |

### `caphe cluster get JOB` / `caphe cluster download JOB` / `caphe cluster workflows`

`get` prints tenant-scoped job status; `download JOB [-o caphe-audit.json]` downloads the bundle and verifies its digest before keeping the file; `workflows` lists registered workflow digests.

### `caphe temporal worker`

Runs a long-lived Temporal worker for one fixed local `--target` and trusted `--workflow` (default `caphe:default`). It registers `caphe.audit.v1` on `--task-queue` (default `caphe-audit`) and writes verified JSON bundles under `--output-dir`. `--concurrency` defaults to 2 audit activities; `--task-concurrency` defaults to 1 scanner task per audit. `--timeout` defaults to 1h. The default `--address` is loopback `127.0.0.1:7233`; remote addresses require `--tls`, with optional `--tls-ca-file`, `--tls-cert`, `--tls-key`, and `--tls-server-name`. See [temporal.md](temporal.md).

## GitHub pull-request reviews

The `github` command group implements the untrusted-analyze → trusted-validate/publish split described in [github-ci.md](github-ci.md). `validate`, `publish`, and `annotations` all require the identity flags `--repository`, `--pr`, `--base-sha`, `--head-sha` together; the artifact must match them exactly.

### `caphe github analyze`

Compares base/head Caphe JSON reports and writes a digest-bound review artifact.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--base-report` / `--head-report` | — | Caphe JSON report per revision |
| `--base-sha` / `--head-sha` | — | full commit SHAs |
| `--repository` / `--pr` | — | expected `owner/repository` and pull request number |
| `-o, --output` | `caphe-pr-review.json` | review artifact output |
| `--summary-output` | — | validated Markdown summary output |
| `--sarif-output` | — | SARIF containing introduced findings |
| `--severity-threshold` | `high` | `info`, `low`, `medium`, `high`, or `critical` |
| `--fail-on-new` | `false` | exit 1 after writing outputs when a new finding meets the threshold |
| `--max-comments` | `10` | inline comment candidates (0–100) |
| `--ai` (+ `--ai-*`, `--ai-serve`, `--max-model-calls` 3, `--max-input-tokens` 2048, `--max-output-tokens` 256, `--max-inference-time` 5m) | off | optional bounded local CPU inference; AI failure never changes the deterministic review |

### `caphe github validate ARTIFACT`

Validates schema, digest, references, and expected PR identity; optionally writes `--summary-output` and `--sarif-output` regenerated from the validated artifact.

### `caphe github publish ARTIFACT`

Publishes only a validated artifact through the GitHub API (`--token` or `GITHUB_TOKEN`, `--api-url` or `GITHUB_API_URL`/`api.github.com`). `--summary-only` publishes the consolidated comment; `--dry-run` validates without API calls.

### `caphe github annotations ARTIFACT`

Emits escaped GitHub workflow annotations (`error` for critical/high introduced findings, otherwise `warning`) with `title`, `file`, and `line` properties. Annotation emission never fails on policy.

## Benchmarking

### `caphe benchmark run [--iterations 1000]`

Measures deterministic fixture normalization and reports unavailable baselines explicitly. See [benchmarking.md](benchmarking.md).
