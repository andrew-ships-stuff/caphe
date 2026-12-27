# Scanner expansion plan

This document tracks proposed coverage after the optional Zizmor adapter and embedded core rule pack landed. The standalone asset candidates and their exact release digests are in [`packaging/standalone/scanner-assets.json`](https://github.com/andrew-ships-stuff/caphe/blob/main/packaging/standalone/scanner-assets.json). Every platform entry is an upstream release asset SHA-256, not a checksum of an unpacked executable. A release pipeline must verify the downloaded archive, its contents, required data, license notices, and tool behavior before redistribution.

## Coverage model

Caphe has fixture-backed, pattern-limited SAST through its embedded Opengrep core pack; dependency inventory through Syft; vulnerability matching through Grype and OSV-Scanner; secret scanning through Gitleaks; workflow scanning through Poutine; and IaC/Kubernetes checks through Checkov, OPA, and Kubescape. “Supports a language” must mean the selected scanner and rules actually inspect that language in a tested fixture. Detecting a manifest or emitting an SBOM alone is not SAST coverage.

| Target | Current path | Candidate addition | Distinct evidence and condition |
| --- | --- | --- | --- |
| GitHub Actions | Poutine and optional [Zizmor](https://github.com/zizmorcore/zizmor) | Broader fixture coverage | Zizmor has a typed offline SARIF adapter and checksum-pinned managed installer. It does not run in the default or standalone workflow. |
| Go | Opengrep core patterns, Syft, Grype, OSV-Scanner | [gosec](https://github.com/securego/gosec) | Go AST/SSA and taint rules. Needs a Go toolchain and resolvable module dependencies; distinguish package load errors from clean scans. Optional typed adapter. |
| Rust | Opengrep core patterns, Syft, Grype, OSV-Scanner | [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) | Dependency license/source/bans policy, rather than another advisory matcher. Existing OSV/Grype findings should be correlated by package and advisory. Explore an optional adapter after output and offline data tests. |
| Java and Kotlin | Opengrep core patterns, Syft, Grype, OSV-Scanner | [SpotBugs](https://github.com/spotbugs/spotbugs) plus security rules, or [PMD](https://github.com/pmd/pmd) | JVM-specific analysis requires compiled classes or a Java runtime and versioned rules. Assess rule licensing and build execution before choosing a bundle. PMD's TypeScript support is copy/paste detection only, not TypeScript SAST. |
| JavaScript and TypeScript | Opengrep core patterns, Syft, Grype, OSV-Scanner | More language-specific fixtures | Prefer improving offline, license-cleared Opengrep rules first. A separate Node/ESLint adapter would add a Node runtime and plugin tree; do not infer security coverage from generic lint results. |
| Terraform and OpenTofu | Checkov, OPA; Opengrep infrastructure-pack `.tf`/`.hcl` patterns, no `.tofu` fixture | [KICS](https://github.com/Checkmarx/kics) | Candidate second IaC engine with SARIF output and Apache-2.0 license. Verify `.tf` and `.tofu` fixtures separately before advertising OpenTofu coverage; the pinned Opengrep engine maps no language to `.tofu`. Checkov's README names OpenTofu, but its [native `.tofu` discovery PR](https://github.com/bridgecrewio/checkov/pull/7401) remains open; do not assume `.tofu` files are scanned. Avoid executing `tofu init` or provider plugins in the repository audit path. |
| Dockerfiles | Checkov; Opengrep infrastructure-pack Dockerfile patterns | [Hadolint](https://github.com/hadolint/hadolint) | Dockerfile and embedded shell lint, SARIF output. Optional typed adapter. GPL-3.0 release binaries require a redistribution decision and notices before inclusion in a standalone artifact. |
| Running web service | None | [ZAP baseline](https://www.zaproxy.org/docs/docker/baseline-scan/), then [Nuclei](https://github.com/projectdiscovery/nuclei) | DAST requires an explicit URL/host allowlist, network policy, traffic budget, and active-testing choice. Keep both outside `caphe:default` until that target type exists. Pin Nuclei templates separately from its binary and disable automatic updates. |

## Fuzzing

Fuzzing needs a user-supplied harness and a bounded execution profile. It cannot be inferred safely from source files, and a crash is a test observation with a reproducer, not automatically a security vulnerability. A future fuzz task should record the harness, seed corpus digest, run duration, crash artifact, and reproduction result. Do not run project build scripts or generated code under the current repository workflow policy (`executeGeneratedCode: false`). Candidate runners are Go's built-in fuzzing, [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) for Rust, [Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) for JVM projects, and [fast-check](https://github.com/dubzzz/fast-check) for JavaScript/TypeScript projects. These are candidates for a separate opt-in workflow, not default scanner adapters or standalone assets yet.

## Packaging and license decisions

- [zizmor](https://github.com/zizmorcore/zizmor/blob/main/LICENSE) is MIT and has an optional adapter and managed installer. It is still only a standalone *candidate*; including its binary would require a license notice. [gosec](https://github.com/securego/gosec) is Apache-2.0 and remains a candidate. Gosec's binary does not include a Go toolchain or project dependencies.
- [Hadolint](https://github.com/hadolint/hadolint/blob/master/LICENSE) is GPL-3.0. Keep the adapter independent from packaging. The manifest marks its assets `review-required`; do not include them automatically in the standalone release.
- [KICS](https://github.com/Checkmarx/kics/blob/master/LICENSE) is Apache-2.0. [TFLint](https://github.com/terraform-linters/tflint) release binaries include BUSL-1.1 code alongside MPL-2.0 code, so they are excluded from the permissive bundle shortlist.
- Third-party rule sets, scanner databases, plugins, and templates need separate version, digest, license, and update policy. An executable pin alone does not make scanner evidence reproducible.

## Integration sequence

1. Extend the optional Zizmor fixture coverage. Evaluate gosec and Hadolint adapters with fixed arguments, strict config allowlists, bounded output, real output fixtures, and malformed/error-output tests. Keep the default workflow unchanged and record scanner versions in execution evidence.
2. Have the standalone release branch consume the shared manifest only after verifying every platform asset, unpacked layout, license notices, and required data. Leave `review-required` assets out of published artifacts pending a redistribution decision.
3. Add language and IaC fixture tests for Go, Rust, Java, Kotlin, JavaScript, TypeScript, Terraform, and OpenTofu. Publish a coverage matrix that distinguishes source SAST, dependency findings, IaC checks, and skipped tools. Add a tool to the default workflow only after those tests and offline behavior are defined.
4. Design DAST and fuzz target contracts as separate proposals before introducing active network traffic or execution of project code.

## Release and CLI observations (2026-12-22)

The three downloaded release files matched the manifest's SHA-256 values. The zizmor tarball contains a flat `zizmor` executable and no license file; its source license must be supplied as a notice when redistributed. The gosec tarball contains `gosec`, `LICENSE.txt`, and `README.md`. Hadolint is a single executable. All three report the pinned versions when run with `--version`.

Linux amd64 and Windows amd64 archives for zizmor and gosec also matched their SHA-256 values. Their layouts are flat: zizmor contains only `zizmor` or `zizmor.exe`; gosec contains `gosec` or `gosec.exe` plus `LICENSE.txt` and `README.md`. Those binaries were inspected as archive contents but not executed on their target operating systems. The other platform archives still require layout inspection by the standalone build.

On small local fixtures, `zizmor --offline --format=sarif --no-exit-codes .`, `gosec -fmt sarif -no-fail ./...`, and `hadolint --format sarif --no-fail Dockerfile` emitted SARIF 2.1.0. Zizmor reported progress outside its SARIF stream; capture stdout and stderr separately. Gosec's SARIF included source snippets, which should be handled as potentially sensitive evidence.

Do **not** treat `gosec -no-fail` plus parseable empty SARIF as a complete clean scan. A deliberately malformed `main.go` produced an SSA/type-error diagnostic, empty `results`, and exit code 0 with `-no-fail`. Without that flag it exited 1, the same code it uses for findings. An adapter must distinguish analysis errors from finding exits using diagnostics or another validated completion signal. Hadolint returned a nonzero exit for a missing Dockerfile even with `--no-fail`; discover applicable files before invoking it and report absent coverage explicitly.

This work relates to [standalone distribution issue #37](https://github.com/andrew-ships-stuff/caphe/issues/37), milestone `v0.1.0`. Adapter and default-workflow changes should link their own issue or originating Discussion and summarize any coverage or packaging decision in the pull request.
