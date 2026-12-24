# Agent 2 plan: next Caphe system work

Baseline: `main` at `6d0a71f` (after PRs #38, #40, #44, and #45). This is a handoff plan, not a claim that the work below is implemented. Use [the roadmap](docs/roadmap.md) for the shipped/planned boundary and [the security model](docs/security.md) for current trust limits. Coordinate against [repository experience issue #36](https://github.com/andrew-ships-stuff/caphe/issues/36) and [standalone issue #37](https://github.com/andrew-ships-stuff/caphe/issues/37); check current branches before starting because other agents share the repository.

## Rules for every work item

- Preserve deterministic scanner evidence, explicit incomplete coverage, optional-scanner `skipped` status, and hypothesis-only AI. A clean report requires complete relevant scanner coverage.
- Keep new scanners in typed adapters with fixed commands, strict config validation, bounded output, and no shell interpolation. Pin every managed binary, model, data snapshot, and rule pack by version and SHA-256.
- Treat `network: disabled` as a recorded policy until a tested OS/container boundary actually enforces it. Never describe it as an egress guarantee.
- Work in small PRs linked to an issue or Discussion and the active milestone. Update `docs/` and the website in the same PR when user-visible behavior changes. Do not edit the generated wiki directly.
- For each PR, run `gofmt -l .`, `go vet ./...`, `go test ./...`, relevant real-tool tests, and `actionlint` for workflow changes. Test release assets on the platform where they will run.

## 1. Make the offline standalone audit useful and reviewable

### 1A. Expand Caphe-owned Opengrep rules

**Why:** `caphe:standalone` currently has one original Go command-injection rule, so a complete execution is still narrow SAST coverage.

**Work:** Define a small, versioned rule pack around high-value patterns in supported languages. Record each rule's author, source, license, examples, and intended limitations. Add positive and negative fixtures, run them with the pinned Opengrep engine, and publish a rule-pack digest in the standalone manifest. Review the history and per-file rights of `opengrep/opengrep-rules` separately; do not import that fork merely because a rule predates its current Commons Clause notice.

**Done when:** Every bundled rule has documented provenance and passing real-engine fixtures; the release manifest identifies the exact pack; docs state its languages and limits; an offline audit uses only those local rules.

### 1B. Finish the bundled-data review

**Why:** The initial offline run embeds a dated Grype database and model, while a Grype database older than five days can cease to provide dependency coverage.

**Work:** Review redistribution and attribution for the aggregate Grype database and its upstream feeds before treating the archive as a broadly distributable data product. Keep the database URL, build time, format, and digest in `ASSET_MANIFEST.json`. Decide whether releases should select the freshest compatible database at build time or consume an explicitly reviewed, immutable database lock; document the reproducibility tradeoff. Surface database age and refresh instructions where users read coverage, and retain the explicit `tools db-update` path. Keep age validation enabled.

**Done when:** The distribution decision and attributions are recorded, the exact snapshot is verifiable from the archive, stale data produces obvious incomplete dependency coverage, and an offline first run succeeds while the snapshot is valid.

### 1C. Validate the actual release archives

**Why:** The PR smoke test ran the Linux amd64 binary; the release pipeline cross-builds four macOS/Linux variants.

**Work:** Install each produced archive on its matching runner, verify executable and embedded-asset digests, run a scanner-only offline fixture, and exercise offline model startup on at least one macOS and one Linux variant. Include a cache-empty first run, a corrupt-cache repair case, and a stale-database coverage case. Check archive checksum, provenance attestation, license files, and manifest before publication. Record artifact size so growth is visible.

**Done when:** All four variants pass a platform-native smoke test and failures block their publication.

## 2. Turn scanner policy into an enforceable boundary

**Why:** [The security model](docs/security.md) says scanner subprocesses have ordinary user privileges. Timeouts and output limits do not restrict filesystem access, process creation, memory, or egress.

**Work:** Choose a supported execution boundary per platform and deployment mode. Start with hostile-repository scans in nonprivileged containers or isolated workers with read-only inputs, writable scratch, resource limits, and explicit egress policy. Test that a scanner cannot reach a network endpoint when disabled, write outside scratch, or access host credentials. Keep any platform without such enforcement clearly marked unsupported for the stronger guarantee. Resolve symlink handling at the target boundary rather than relying on individual scanners.

**Done when:** A documented threat model, enforcement tests, and user-visible capability status agree. Do not silently upgrade the meaning of existing workflow `network` values.

## 3. Extend scanner coverage deliberately

**Work:** Continue the parallel zizmor, gosec, and Hadolint prototypes as optional typed adapters. For each, verify a fixed release version, per-platform digest, license and redistribution conditions, output contract, redaction needs, fixture behavior, and real-tool CI before including it in a managed or standalone distribution. Hadolint's GPL terms need a distribution review. Keep adapter availability distinct from installation and from actual scan coverage. Update the manifest and site only after the shipped binary really contains the tool.

**DAST gate:** Define target identity, allowed hosts/ports, authentication, crawl/attack scope, egress, rate/time budgets, consent, and evidence handling before adding ZAP or Nuclei. The current repository target type and `allowActiveTesting: false` are not a DAST authorization model.

**Done when:** Each new adapter has deterministic validation and parser tests, real-tool fixtures, explicit skipped/failure semantics, and a verified platform/license matrix. No active scanner runs without an explicit target and policy.

## 4. Prove the deployment path before expanding the control plane

**Why:** AWS Compose/EKS/ECS templates now exist, but [the deployment guide](docs/deployments.md) does not claim live AWS provisioning or production network enforcement. The cluster image still lacks an offline Opengrep rule pack.

**Work:** Run one disposable end-to-end deployment per supported path with least-privilege IAM, TLS, secret rotation, database maintenance, offline workers, and verified bundle download. Capture exact cost and teardown steps. Check that scanner/model/database versions in images match the release manifest and that offline workers have usable rules and fresh vulnerability data. Add idempotency keys before automatic client retries; then evaluate OIDC and object storage against measured queue and retention needs. Leave task-level fan-out and a Kubernetes controller until the job API and bundle schema stabilize.

**Done when:** An operator can reproduce a secure deployment and see a complete or explicitly incomplete result; failure and recovery paths are exercised without assuming exactly-once execution.

## 5. Measure detection quality and CPU cost

**Why:** [The benchmark page](docs/benchmarking.md) currently measures one synthetic Opengrep normalization fixture; it does not establish accuracy or AI benefit.

**Work:** Build a versioned corpus with vulnerable and clean negatives, expected evidence locations, and separate development/evaluation sets. Compare scanner-only, deterministic correlation, CPU AI, and independent verification on the same fixtures. Record precision/recall, false positives/negatives, provenance completeness, wall time, CPU time, peak memory, tokens, and verified additional findings per CPU-hour. Keep `not_run` for unavailable baselines; publish raw results and methodology before making performance or accuracy claims.

**Done when:** Repeated runs produce comparable reports, every claim traces to a fixture and baseline, and hypothesis text never counts as a confirmed finding.

## Suggested order and ownership boundary

1. Parallelize **1A rules** and **1B data/legal review**; neither needs new scanner adapters.
2. Add **1C archive tests** before the next standalone release; use the exact assets being published.
3. Prototype **2 isolation** alongside **3 passive adapters**. Hold DAST integration until its target-policy decision is documented.
4. Exercise **4 deployment** with the current API before adding OIDC, object storage, fan-out, or a controller.
5. Build **5 corpus and metrics** early enough to judge whether rule and AI changes improve results, then expand its baselines incrementally.

Create separate issues/PRs for these slices. Keep #36 and #37 as coordination anchors rather than using one large implementation PR.
