# Opengrep rules creation guide for overnight agents

This is an operational handoff for maintaining Caphe's original, MIT-licensed rule packs. Read `AGENTS.md`, `docs/security.md`, `docs/standalone-rules.md`, `docs/rules-contributing.md`, `rules/README.md`, and [Discussion #60](https://github.com/andrew-ships-stuff/caphe/discussions/60) before editing. Issues [#65](https://github.com/andrew-ships-stuff/caphe/issues/65) and [#66](https://github.com/andrew-ships-stuff/caphe/issues/66) track the initial implementation. Follow the active milestone and PR governance in `AGENTS.md` for later work.

## Nonnegotiable boundaries

- Write original Caphe rules. Do not fork, copy, translate, or bulk import `opengrep/opengrep-rules`; its archived rule text is Commons Clause restricted. The active Opengrep engine is a separate dependency and does not grant rights to rule text. Consider a third-party rule only after documenting that exact file's provenance, license, redistribution terms, and notices in a tracked review.
- Fetching a third-party rule at runtime does not change its license or grant Caphe redistribution rights. A repository-level MIT label in an alternative rule collection is not enough: review every candidate file and its history before import. Until that review is recorded, leave third-party rules outside Caphe's embedded packs.
- Preserve deterministic local execution. A rule must not invoke a shell, build script, network fetch, auto-fix, or other project code. The scanner adapter constructs a fixed argument array. Keep remote presets explicit and labeled unpinned.
- A pattern match is an observation, not proof of attacker control or exploitability. Choose severity from what the pattern itself proves. Keep uncertain or noisy patterns in `experimental`; do not inflate the `core` rule count merely to look comprehensive.
- Do not duplicate Gitleaks secret detection, Poutine or Zizmor workflow checks, or dependency advisory scanners.
- Never treat parser errors, skipped rules, incomplete scans, or missing optional scanners as a clean result. Preserve the optional LLM's hypothesis-only boundary.

## Current layout and identity

- `rules/core/`: default high-signal source, one YAML file per rule.
- `rules/infrastructure/`: optional Terraform and Dockerfile source.
- `rules/experimental/`: optional patterns needing more calibration.
- `rules/aliases.json`: old-to-current ID mappings when an ID changes. Keep existing IDs stable whenever possible.
- `tests/fixtures/rules/<pack>/<rule>/`: one positive and one negative fixture per rule. `tests/fixtures/rules/regression/` is a Caphe-authored MIT synthetic corpus.
- `scripts/build-rulepacks/`: deterministic source validator and pack generator.
- `internal/rulepack/packs/`: generated canonical YAML and `manifest.json`; these bytes are embedded in ordinary and standalone binaries.

The current pack version is `1.3.0`, built for pinned Opengrep `2.2.0`. The core pack has 96 rules across Go, Python, JavaScript, TypeScript, Java, Kotlin, Scala, Rust, C, C++, C#, PHP, Ruby, and Solidity. This includes 30 AI-focused observations; most use model/agent-related identifier names as source heuristics and are not cross-function taint analysis. See `docs/rule-research-1.3.md` for current OWASP GenAI guidance, selected advisories, and explicit non-coverage. Infrastructure has 11 rules (Terraform `.tf`/`.hcl`, Dockerfile, Kubernetes YAML); experimental has 26 rules. The regression corpus is four files with six expected core findings. These are fixture-backed observations, not broad language coverage or a measured production false-positive rate. Read the current manifest before quoting a digest or count; these values change when rules change.

## One rule at a time

1. Select a concrete risk and API/configuration shape. Search existing `caphe.*` IDs and aliases first. State exactly what the pattern can and cannot establish. Prefer a narrow pattern over a speculative data-flow claim.
2. Add one `rules/<pack>/<slug>.yaml` file. Use the MIT SPDX header and one `rules:` entry with a stable `caphe.<language>.<class>.<slug>` ID. Include a clear message, calibrated severity, one supported language, and metadata: `owner`, `supported_engine`, `provenance`, `license`, `rationale`, `severity_rationale`, positive and negative fixture paths, and expected finding start/end lines. The builder rejects duplicate IDs, missing metadata, absent fixtures, and auto-fixes.
3. Write original minimal positive and negative fixtures. The negative case should resemble the positive case while removing the risky condition, not merely be an empty file. Add alias/wrapper and safe API variants when they improve precision. Keep Go fixtures in separate directories to avoid package symbol collisions under `go test ./...`.
4. Generate packs from the repository root with `go run ./scripts/build-rulepacks`. Inspect the source and generated diff. Confirm the intended pack contains the rule and that `core` did not change for an optional rule. Bump the semantic pack version for behavioral changes and update release/upgrade notes.
5. Run the pinned real-engine test. It checks exact IDs, paths, start/end lines, positive findings, negative non-findings, scanned-file count, zero errors, and zero skipped rules. Fix either the rule or fixture when it fails; do not weaken the assertion to accept an incomplete scan.
6. Run the fixed regression corpus. Compare finding IDs/count and runtime to the documented baseline. The initial macOS arm64 reference is about 0.19 seconds wall time and 90.5 MB peak resident memory for four synthetic files; it is not a cross-platform guarantee. Investigate meaningful increases before promotion.
7. Update `rules/README.md`, `docs/standalone-rules.md`, `docs/rules-contributing.md`, the website coverage page, and upgrade guidance when claims or defaults change. Explicitly say which languages, file types, APIs, and risk classes have fixtures. Do not claim coverage for a language or file type, including OpenTofu `.tofu`, without new tested rules.

## Exact validation commands

```bash
bash scripts/install-tools.sh --tools opengrep
CAPHE_TEST_OPENGREP_BIN="${XDG_CACHE_HOME:-$HOME/.cache}/caphe/bin/opengrep" go test ./internal/rulepack -run 'TestRealRuleFixtures|TestRealRegressionBaseline' -count=1 -v
go run ./scripts/build-rulepacks --check
gofmt -l .
go vet ./...
go test ./...
go test ./tests/e2e -count=1
```

The managed installer verifies the pinned engine checksum. CI runs real rule fixtures with native Opengrep assets on macOS, Linux, and Windows amd64. Windows arm64 has no pinned native Opengrep asset in this revision. If changing a workflow file, run actionlint on `.github/workflows/*.yml`. If changing the site, run `npm ci`, `npm run build`, and `npm run test:links` from `website/`. Record which checks actually ran; a skipped real-engine test is not a pass.

## Lock and rollout safety

`caphe:rules-core` is the offline default. Workflow lock `caphe.dev/lock/v1alpha3` records the pack reference, version, digest, count, and supported engine. Execution verifies bundled or extracted bytes before starting Opengrep. Standalone's `ASSET_MANIFEST.json` must describe the same core bytes. Old `v1alpha2` locks and `caphe:standalone-rules` require explicit migration; never reinterpret them silently. Local custom rules may use `rulesetDigest` and execute from a verified snapshot. Explicit remote presets remain unpinned and must not be described as reproducible.

When the core pack changes, verify ordinary and standalone audits against the same generated digest, review finding and severity changes, and explain the migration in the PR. Run real-rule fixtures and relevant end-to-end tests before proposing a default change. Inspect scanner error and skipped-task coverage in audit evidence.

## Overnight work discipline

Work on a short-lived branch based on current `main`, never push to `main`. Before editing, inspect `git status --short`; do not overwrite another agent's dirty file. Save progress frequently under `.agent-progress/` with the branch, files changed, decisions, tests run, current failures, and next action so a replacement model can resume safely. Keep one logical change per commit. Stage only explicit paths, inspect `git status --short` and `git diff --cached --stat`, scan the staged diff for secrets as required by `AGENTS.md`, then run `gofmt -l .`, `go vet ./...`, and `go test ./...` before every commit. Link the PR to a tracked issue or Discussion and active milestone. Do not merge an unreviewed rule pack.

If time runs short, leave a precise progress file and a passing, reviewable branch. Report incomplete platform checks, fixture gaps, performance data, and licensing reviews plainly. Do not promote an untested rule into `core` to satisfy a count target.
