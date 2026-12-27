# Standalone distribution notices

The standalone archive contains one Caphe executable with separately built third-party executables and data embedded as payloads. Caphe invokes scanners as subprocesses after verifying and extracting them to a private cache. Caphe itself remains MIT licensed; each payload retains its own license. Copies of the license texts accompany this notice in `licenses/`.

| Component | Pinned version | License text | Source |
| --- | --- | --- | --- |
| Opengrep | v2.2.0 | `licenses/opengrep-LGPL-2.1.txt` | https://github.com/opengrep/opengrep/tree/9978e7fc9109cad51f34b7ee1aa6e856e5e9f348 |
| Syft | 1.57.1 | `licenses/syft-Apache-2.0.txt` | https://github.com/anchore/syft/tree/v1.57.1 |
| Grype | 0.121.3 | `licenses/grype-Apache-2.0.txt` | https://github.com/anchore/grype/tree/v0.121.3 |
| Gitleaks | 8.30.1 | `licenses/gitleaks-MIT.txt` | https://github.com/gitleaks/gitleaks/tree/v8.30.1 |
| Poutine | 1.1.4 | `licenses/poutine-Apache-2.0.txt` | https://github.com/boostsecurityio/poutine/tree/v1.1.4 |
| llama.cpp | b12359 | `licenses/llama.cpp-MIT.txt` | https://github.com/ggml-org/llama.cpp/tree/b1b770d90d94cad9e9ea5b993bdbc383a522fb28 |
| Qwen2.5-1.5B-Instruct Q4_K_M | SHA-256 in `ASSET_MANIFEST.json` | `licenses/qwen-Apache-2.0.txt` | https://huggingface.co/bartowski/Qwen2.5-1.5B-Instruct-GGUF |
| Grype vulnerability database | build date and SHA-256 in `ASSET_MANIFEST.json` | See data attribution below | https://grype.anchore.io/databases |

The Opengrep source link above identifies the corresponding source for the bundled LGPL-2.1 executable. Its complete source can be downloaded from that commit. Caphe's original MIT rules live under `rules/` and are deterministically built into `internal/rulepack/packs/core.yaml`; the same bytes are embedded in ordinary and standalone binaries. No rules are copied from `opengrep/opengrep-rules` into this distribution.

The Grype database aggregates upstream vulnerability feeds. The GitHub Advisory Database is one source and uses CC-BY-4.0; its license text is included as `licenses/github-advisory-CC-BY-4.0.txt`. Grype's database build date, URL, and checksum are recorded in `ASSET_MANIFEST.json`. Caphe's source repository has a source-by-source review inventory in `docs/standalone-data-review.md`; several feeds still need redistribution and attribution verification for the exact snapshot. This notice does not claim that the database is licensed as a whole under Apache-2.0. Grype's own age validation remains enabled, so an old snapshot can stop producing dependency findings until refreshed.
