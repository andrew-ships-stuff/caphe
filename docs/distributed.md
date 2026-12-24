# Distributed execution

Caphe's local engine can run as a self-hosted service: the same compiled workflow, the same scanners, and the same digest-pinned audit bundle, behind an authenticated control plane with horizontally scalable workers. `caphe cluster` is the implementation; [cluster.md](cluster.md) documents the full submission contract, security controls, and current limitations, and [deployments.md](deployments.md) covers tested Docker Swarm, Compose, and Minikube stacks.

## Components

```text
caphe cluster submit/get/download/workflows   (client)
        |
        v
control plane (caphe cluster serve)
  - bearer-token tenant auth (--auth-file)
  - pre-registered compiled workflow locks only (--workflow)
  - bounded submissions: archive/Git source, CPU, memory, timeout, network
  - Git acquisition at an immutable commit, in the control plane only
  - shared queue directory (--root)
        |
        v
workers (caphe cluster worker)
  - claim jobs with renewable leases
  - execute the normal audit DAG in job-local temporary state
  - persist only redacted bundles and derived reports, then delete temp state
  - operator-owned CPU inference from a pre-provisioned model cache
```

The control plane never hands workers scanner commands or AI settings: workers execute pre-registered compiled locks against normalized, immutable source snapshots (uploaded ZIPs or Git commits resolved to an exact SHA). Network-isolated workers need no Git or external access because acquisition happens before enqueueing.

## Guarantees and boundaries

- Submissions are tenant-scoped; jobs and bundles are only visible to the owning tenant.
- Downloaded bundles are digest-verified client-side; `caphe cluster download` deletes the file if verification fails.
- Lease renewal provides at-least-once execution and stops stale workers from publishing after their job is reclaimed. Exactly-once execution is not claimed.
- The first implementation uses an atomic filesystem queue on a shared volume. It does not provide object-storage result persistence, OIDC, encrypted storage, task-level fan-out, capability-aware placement, or a `SecurityAudit` CRD.
- CPU/memory requests are admitted against server policy and bounded by worker container resources; they are not per-job OS isolation.

Task-level distributed fan-out, capability-aware placement, NATS transport if operational testing justifies it, OIDC, object storage, and a Kubernetes `SecurityAudit` custom resource remain future work; see [roadmap.md](roadmap.md).
