# Releasing Caphe

Every push to `main` creates a `vMAJOR.MINOR.PATCH` tag and starts the release workflow. The release cross-compiles macOS, Linux, and Windows archives for amd64 and arm64, publishes SHA-256 checksums and GitHub build-provenance attestations, and updates the Homebrew formula after the GitHub release succeeds.

After the regular release is published, the separate standalone workflow builds macOS and Linux archives for amd64 and arm64. Each embeds checksum-pinned scanners and model weights plus an active Grype database chosen by the pinned Grype executable. The database's exact URL, build time, and SHA-256 are preserved in `ASSET_MANIFEST.json`; the workflow verifies its archive checksum before building. The archive also carries third-party license texts. Standalone artifacts are not used by the Homebrew formula. A database snapshot can age out after five days, so consumers must refresh it for later dependency scans.

Each standalone archive is built and smoke tested on a runner matching its OS and architecture. The package job extracts the archive, checks its manifest, logs its checksum and size, and runs an offline scanner-only audit. Publication and provenance attestation start only after all four package jobs succeed. The shared `caphe:rules-core` pack is checked against positive and negative fixtures with the checksum-pinned Opengrep 2.2.0 engine in each package job. The manifest records pack version, digest, rule count, and engine version. The ordinary binary embeds those same core bytes, while standalone additionally embeds the engine executable. Linux/amd64 also exercises offline worker model startup. Corrupt-cache repair, model startup on the other platforms, and a database that has aged beyond Grype's validity window need separate verification before a broader first-run guarantee.

Review the selected Grype snapshot's upstream data rights and attributions before publishing a standalone release. [The current review inventory](standalone-data-review.md) records unresolved feeds and proposes an immutable snapshot lock. The build currently selects the freshest compatible database and records its identity afterward; its published checksum alone does not complete the upstream rights review.

## Version selection

The version workflow reads every commit message since the previous release. Use a `Semver: major`, `Semver: minor`, or `Semver: patch` trailer, or the equivalent `[major]`, `[minor]`, or `[patch]` marker. Major takes precedence over minor, and minor takes precedence over patch across a multi-commit merge.

Conventional commits are also recognized: `BREAKING CHANGE:` and a type ending in `!:` select major, while `feat:` and `feat(scope):` select minor. Commits without a recognized marker default to patch. The first unmarked release is `v0.1.0`.

## One-time Homebrew tap setup

1. Create the public repository `andrew-ships-stuff/homebrew-tap` with a `main` branch.
2. Add a fine-grained personal access token as the `HOMEBREW_TAP_TOKEN` Actions secret in the Caphe repository. Limit the token to `andrew-ships-stuff/homebrew-tap` with read/write access to repository contents.
3. Keep branch protection compatible with formula updates made by the release workflow, or grant the token permission to use the required update path.

The default `GITHUB_TOKEN` is intentionally used only for Caphe release assets. The separate token is needed because GitHub does not allow that repository-scoped token to write to the tap repository.

## Publish a release

Merge a green pull request to `main`. The version workflow tags the merge commit and explicitly dispatches the release workflow. The explicit dispatch is required because tags pushed with the repository's `GITHUB_TOKEN` do not themselves start another workflow.

For a manually managed release, run the required tests on the exact commit and push a semantic-version tag:

```bash
gofmt -l .
go vet ./...
go test ./...
git tag -a v0.1.0 -m "Release v0.1.0"
git push origin v0.1.0
```

The workflow validates the tag, creates or updates the GitHub release, and writes `Formula/caphe.rb` in the tap. Once it completes, verify the public install path:

```bash
brew update
brew install andrew-ships-stuff/tap/caphe
caphe version
brew test andrew-ships-stuff/tap/caphe
```

Re-running the workflow for the same tag replaces its release assets and updates the existing formula rather than creating a duplicate file.
