---
title: Cluster execution
description: Run immutable Caphe audit jobs through an authenticated API and offline worker pool.
---

`caphe cluster` exposes the normal compiled workflow and digest-verified audit bundle through a control plane and scalable workers. A job accepts exactly one immutable source: an uploaded ZIP archive, an HTTPS Git repository plus a full commit SHA, or bounded text through the dedicated text endpoint.

Register `caphe:text-fast` or `caphe:text-deep` for text jobs. An authenticated `POST /v1/text-jobs` accepts `{"workflowDigest":"sha256:...","text":"..."}` and returns a job ID. Poll `GET /v1/jobs/{id}` and fetch the redacted result at `GET /v1/jobs/{id}/bundle`. Input is limited to 1 MiB of UTF-8. Raw text is removed after terminal completion; external shared-filesystem snapshots may retain earlier bytes. Text jobs skip AI review and use only server-registered workflows that include `scanner.text`.

For a service with one registered workflow, the common client path is:

```bash
caphe cluster audit ./repository --endpoint https://caphe.example.internal
caphe cluster audit https://github.com/example/repository.git --endpoint https://caphe.example.internal --json
```

Set `CAPHE_CLUSTER_TOKEN` for authentication. This command submits the target, waits for completion, and downloads a verified bundle. `--json` prints its findings and scanner coverage. An HTTPS Git URL resolves to a full commit before submission; use `--ref COMMIT_SHA` to choose one explicitly. With multiple registered workflows, add `--workflow-digest`.

The underlying job commands remain available:

```bash
caphe cluster workflows

caphe cluster submit --archive repository.zip \
  --workflow-digest sha256:... \
  --cpu 1 --memory 1GiB --timeout 30m --wait

caphe cluster get job-...
caphe cluster download job-... --output caphe-audit.json
```

Git branches and tags are not accepted as refs. The control plane host-allowlists Git origins, verifies the resolved commit, and turns the checkout into a bounded archive. Workers therefore need no Git credentials or network access.

ZIP uploads unwrap a single visible wrapper directory but preserve hidden repository directories such as `.github/`, including snapshots containing only workflows.

## Security boundary

- Bearer tokens map to tenants; status and result downloads are tenant-scoped.
- Only server-registered compiled workflow digests can run.
- Upload, expanded-size, file-count, CPU, memory, duration, concurrency, and output limits are bounded.
- Raw scanner artifacts use temporary job-local storage. Persisted finding properties are redacted before the bundle digest is recomputed.
- CPU inference is enabled by default under worker-owned configuration. One private runtime shares verified model weights across jobs. Clients cannot choose models or inference policy. All model output remains an unverified hypothesis.
- Remote clients require HTTPS. Plain HTTP is accepted only on loopback.

Docker Compose and Helm packaging are included under `deployments/`. The Helm worker has default-deny ingress and egress and no Kubernetes service-account token.

The cluster image includes default model weights at `/opt/caphe/models`; workers verify them without network access. Host workers use `--ai-model-cache` to select pre-provisioned weights, or `--ai=false` to disable inference. Use `--ai-threads` and `--ai-parallel` to tune the shared runtime. The Compose and AWS deployment guides include a networked Grype database updater that writes to shared storage; workers remain offline. Audit bundles distinguish failed scanners from unavailable tools and report incomplete coverage independently of finding counts.

:::caution
The first release uses a shared-volume filesystem queue and at-least-once leases. It does not yet provide a Kubernetes custom resource, OIDC, object storage, task-level fan-out, or exactly-once execution.
:::
