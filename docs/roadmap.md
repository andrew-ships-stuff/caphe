# Roadmap

The exact boundary between implemented and planned functionality lives here; [website roadmap](https://andrew-ships-stuff.github.io/caphe/roadmap/) mirrors it for readers.

## Current state

Audit integrity now includes package-instance finding identities, scanner-response validation, snapshot secret scanning, explicit incomplete coverage, cross-scanner remediation groups and evidence-backed advisory aliases. Release builds embed the pinned native CPU runtime. Local audits enable inference by default; cluster workers share a pre-provisioned model across concurrent jobs. Inference is still an automatically managed loopback subprocess, not an in-process model engine. Model preparation and generation are bounded, and report metadata exposes review coverage and token usage. Semantic security accuracy and optimal thread/slot settings still require workload-specific evaluation.

## Implemented in this snapshot

- Foundational Go CLI and interactive setup ([cli.md](cli.md), [getting-started.md](getting-started.md))
- SQLite schema and content-addressed artifacts ([architecture.md](architecture.md))
- Canonical workflow compilation and tamper validation ([workflows.md](workflows.md))
- Bounded concurrent local execution ([audit.md](audit.md))
- Opt-in local resume with digest-checked target snapshots, selected task findings, and reusable artifacts; typed task-output references with producer binding ([workflows.md](workflows.md))
- Authenticated whole-audit cluster submission and renewable worker leases ([cluster.md](cluster.md), [distributed.md](distributed.md))
- Tenant-scoped idempotency keys and retry repair for cluster submissions; opt-in SQS workers, SQS-triggered Lambda, ECS SQS templates, and fixed-target Temporal workers ([sqs.md](sqs.md), [aws-lambda.md](aws-lambda.md), [temporal.md](temporal.md))
- Docker Compose and Helm packaging with offline workers; Swarm, Compose, and Minikube stacks with integration tests ([deployments.md](deployments.md))
- Opengrep/Syft/Grype/Gitleaks/Poutine/Zizmor/OPA/OSV-Scanner/Checkov/Kubescape adapters; Zizmor runs offline as an optional GitHub Actions scanner ([adapters.md](adapters.md))
- Bounded stdin text checks and registered-workflow cluster text jobs with redacted hypothesis indicators ([cli.md](cli.md#caphe-text), [cluster.md](cluster.md#text-jobs))
- JSON/SARIF/HTML/Markdown reports ([cli.md](cli.md#caphe-report-audit_bundle))
- Typed evidence allowlists and exact source-location graph edges
- CPU hardware inspection and recommendations ([inference.md](inference.md))
- Scriptable, deterministic AI model review with a template, public Hugging Face collection intake, scoped requirement answers, and conditional threat prompts; optional private-service hypotheses remain separate ([model-review.md](model-review.md))
- Digest-verified model download and ephemeral loopback `llama.cpp` lifecycle ([inference.md](inference.md))
- Strict invariant validation; LLM output is always hypothesis-labeled ([compiled-ai.md](compiled-ai.md))
- CLI end-to-end coverage; checksum-pinned macOS/Linux Bash and Windows PowerShell tool provisioning, subject to upstream platform assets ([platform-support.md](platform-support.md))
- Real Opengrep/Syft and Poutine execution paths
- GitHub pull-request review: untrusted analysis plus trusted publish split, composite Action, and annotations ([github-ci.md](github-ci.md))
- Security engineering workbench UI (`caphe ui`) with same-origin API proxy ([deployments.md](deployments.md#workbench))
- Documentation-to-wiki publishing: `docs/` is the source of truth, synced automatically on merge and by `make wiki-sync` ([documentation.md](documentation.md))
- Cloudflare Worker edge proxy for an external, authenticated Caphe cluster API; native scanner execution remains on Caphe workers ([cloudflare.md](cloudflare.md))
- Separate macOS/Linux standalone build embedding the five default scanners, the shared original `caphe:rules-core` pack, a dated Grype database, llama.cpp, and the default Qwen model. SAST coverage is limited to fixture-backed rules.

## Next

- OIDC, object storage, and a Kubernetes `SecurityAudit` controller
- Durable queue and artifact backends for a future Cloudflare Container worker deployment
- Broader resume eligibility for scanners with independently verifiable rules and data identities
- More typed task I/O bindings beyond the current Syft-to-Grype artifact reference
- Richer SBOM/package/image/RBAC graph correlation
- Verification strategies and state transitions
- Inference response cache commands
- Richer managed-model selection and lifecycle commands
- Additional model-review source connectors and hosted/local-CLI AI commentary adapters
- Positive/negative authorization demo
- Benchmark harness ([benchmarking.md](benchmarking.md))
- Remaining OS sandbox controls
- Import/export
- Pinned real-scanner CI for the newer adapters
- Wider real-tool e2e on Windows beyond the pinned Zizmor smoke test (unit tests run on the Ubuntu/macOS/Windows matrix)
- Additional fixture-backed Caphe rules, database refresh UX, and Windows standalone artifacts after complete pinned native scanner assets are available

## Later

- Task-level distributed fan-out
- Capability-aware placement
- NATS transport if operational testing justifies it
- Security-knowledge compilation after validation/approval controls exist
