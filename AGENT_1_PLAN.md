# Agent 1 plan: make repository audits dependable in production

Status: planning only, based on `main` on 2026-12-23. Track implementation as
small PRs linked to [issue #36](https://github.com/andrew-ships-stuff/caphe/issues/36)
or a narrower issue. The [roadmap](docs/roadmap.md) records the broader feature
boundary; this file orders the next work by what a scanner operator needs to
verify. Scanner candidates and license notes live in
[the scanner expansion plan](docs/scanner-expansion-plan.md).

## Current baseline

- `caphe audit TARGET` accepts a directory, ZIP, or HTTPS Git URL. `caphe cluster
  audit TARGET` submits a job, waits, and retrieves a digest-verified bundle.
- The standalone macOS/Linux build embeds the five default scanners, CPU model,
  a dated Grype database, and one Caphe-owned Go SAST rule. Its offline SAST
  coverage is deliberately narrow; the database expires under Grype's age rule.
- Compose, Helm, and AWS EC2/EKS/ECS deployment recipes exist. Cluster workers
  stay offline; a separate maintenance task refreshes their shared Grype data.
  The AWS recipes have not been proved by an end-to-end run in an AWS account.
- Existing Checkov, OPA, OSV-Scanner, and Kubescape adapters are optional and
  are not a promise of complete repository or infrastructure coverage.

## P0: finish the first-use contract

### 1. Verify the exact user journeys on release artifacts

Build the ordinary and standalone binaries for each supported platform. In a
fresh home directory, audit a local repository, a ZIP of that repository, and
an HTTPS Git URL. Check that the output identifies the immutable Git commit,
the scanners that actually ran, failures/skips, the bundle digest, and the
finding count. Repeat one scan with `--ai=false` so the scanner-only path stays
independent of model availability. Use real scanner executables for at least
one Linux and one macOS run; keep fake tools in the portable default tests.

Done when a checked-in smoke procedure and CI job produce verified bundles for
all three target forms, and a clean standalone first run succeeds without
downloading scanners, rules, model weights, or a Grype database. A stale bundled
database must report incomplete dependency coverage and offer the explicit
refresh command; it must never be treated as a clean scan.

Likely files: `tests/e2e/`, `scripts/`, `.github/workflows/`, `docs/audit.md`,
`docs/getting-started.md`, and website command examples.

### 2. Make scanner coverage visible before and after every audit

Define a small coverage matrix by target type and scanner: SAST rules,
dependency inventory, vulnerability matching, secrets, CI workflows, and IaC.
Show the selected workflow's expected scanners in `doctor` or audit preflight,
then include observed scanner versions, rule/data identities where available,
and per-task status in the bundle. Keep `skipped` and `failed` distinct. A green
health endpoint must not imply a complete scan.

Done when fixture tests prove that a missing tool, an expired Grype database,
an unavailable Opengrep ruleset, and an empty valid result each produce distinct
coverage. The website and README must use those same meanings.

Likely files: `internal/cli/`, `internal/audit/`, `internal/adapters/`,
`internal/workflow/bundled/`, `docs/adapters.md`, and website coverage copy.

### 3. Repair documentation drift from the merged CLI and AWS work

`docs/aws.md` still presents the lower-level `cluster submit` flow as the main
submission example and says `cluster audit` is tracked in a PR, although that
command is shipped. `docs/cluster.md` still shows a raw Compose `up` command
that bypasses the Grype database bootstrap performed by `make deploy-compose`.
Update these examples and exercise every published command in a disposable
environment. Keep the wiki as the generated mirror of `docs/`.

Done when docs, README, and website give the same shortest local, standalone,
and cluster paths, with current commands and accurate scanner limitations.

## P0: prove the three AWS paths

### 4. Run the same authenticated scan on EC2, EKS, and ECS

Use a dedicated test account and private networking. Deploy immutable image
digests, a tenant secret, the shared queue, and the Grype updater. Submit both a
ZIP and an immutable Git commit through the workbench/API endpoint. Wait for a
bundle, verify its digest, and compare its task coverage with the local smoke
fixture. Exercise tenant isolation, secret rotation, queue persistence across
worker restart, and a failed updater. Delete test resources after collecting
redacted logs and deployment notes.

For EKS, verify EFS access point ownership and that the worker NetworkPolicy
actually denies egress with the selected CNI. For ECS, verify the worker task
security group has only the intended EFS path and no internet egress. For EC2,
verify host loopback binding and a worker with `network_mode: none`. Treat these
as deployment tests, not assumptions inferred from YAML.

Done when each path has a repeatable smoke script or checklist, recorded image
digests and resource inputs, a passing authenticated end-to-end bundle, and an
explicit network-isolation result. Do not claim a path production-verified
until it has passed in AWS. This work needs an AWS account and operator-approved
spend; the repository can prepare the scripts and test definitions first.

Likely files: `deployments/aws/`, `deployments/docker/`,
`deployments/helm/caphe/`, `tests/deployments/`, and `docs/aws.md`.

## P1: expand useful checks without weakening evidence

### 5. Build a tested offline rule and infrastructure-check path

Expand Caphe-owned Opengrep rules with explicit source and license provenance.
Start with language and infrastructure fixtures that demonstrate a rule firing
and a clean negative case. Decide which optional IaC scanner can be installed
and run reproducibly without executing repository build scripts or fetching
unreviewed policy at scan time. The existing scanner expansion plan owns the
zizmor, gosec, Hadolint, and later KICS evaluation; coordinate there instead
of adding overlapping adapters in this work item.

Done when each advertised language or IaC format has a real positive and
negative fixture, tool/ruleset/data digests where applicable, error-output
tests, and a clear offline/network statement. Only then add it to a default
workflow or standalone asset. Optional scanners still degrade to `skipped`.

### 6. Harden untrusted repository execution

Inventory every subprocess and target-file read. Add enforceable resource and
network isolation for host scans where the OS supports it, or require an
operator-selected sandbox profile and report when it is absent. Test symlinks,
archive limits, Git acquisition, output size, cancellation, and secret
redaction at the trust boundary. Keep scanner argument arrays and prohibit
executing project hooks by default.

Done when a malicious fixture cannot escape the selected target or bypass the
declared network/resource boundary, and the audit reports a policy failure
rather than pretending the requested isolation was enforced. Record platform
gaps explicitly in `docs/security.md`.

## P2: service operations after the baseline is proved

Define the API contract in an OpenAPI document with asynchronous job state,
tenant errors, coverage, and bundle verification examples. Add idempotency
keys and retention/backup/restore tests for the shared filesystem queue before
claiming high availability. Evaluate OIDC, object storage, and a Kubernetes
controller as separate design decisions with migration and authorization tests.
Do not make model output authoritative or turn the current repository scan into
active web testing or project-code execution.

## Delivery order

1. Documentation drift and the release-artifact smoke suite.
2. Coverage reporting and real AWS deployment validation.
3. Offline rule/IaC coverage and host isolation, each in its own reviewed PR.
4. API and storage redesign only after the three current deployment paths have
   measured operational results.

For every PR: link its issue/Discussion and milestone, update affected docs and
site copy in the same change, run the required Go and website gates, and state
which scanners and deployment paths were actually exercised.
