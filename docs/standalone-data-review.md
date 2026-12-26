# Standalone vulnerability data review

The standalone build embeds an Anchore Grype database archive. `ASSET_MANIFEST.json` records its URL, schema, build time, and SHA-256. `scripts/embed-standalone/main.go` selects an active v6 snapshot no more than five days old at build time and verifies its published checksum. This gives each built archive a verifiable snapshot, but two builds at different times can use different databases. The database archive currently contains a single `vulnerability.db` SQLite file. The exact providers and source rights for a selected snapshot need a release-specific review; the Apache-2.0 license of the `grype-db` builder does not establish rights to every upstream record.

[Anchore's Grype data-source reference](https://oss.anchore.com/docs/reference/grype/data-sources/) currently lists these inputs. This is an upstream inventory, not proof that every listed source appears in a particular snapshot. “Pending” means the exact feed's redistribution and attribution terms, and inclusion in the selected snapshot, have not been verified for Caphe's bundled archive.

| Upstream source | Provider | Rights and attribution review |
| --- | --- | --- |
| AlmaLinux OSV Database | `alma` | Pending |
| Alpine SecDB | `alpine` | Pending |
| Amazon Linux Security Center | `amazon` | Pending |
| Microsoft AzureLinux OVAL | `mariner` | Pending |
| Bitnami Vulnerability Database | `bitnami` | Pending |
| Chainguard Security | `chainguard` | Pending |
| Chainguard Libraries OpenVEX | `chainguard_libraries` | Pending |
| Debian Security Tracker | `debian` | Pending |
| ECHO Security | `echo` | Pending |
| GitHub Security Advisories | `github` | [CC-BY-4.0](https://github.com/github/advisory-database/blob/main/LICENSE.md); license text included in `packaging/standalone/licenses/`; verify attribution in the exact snapshot |
| Microsoft CBL-Mariner OVAL | `mariner` | Pending |
| MINIMOS Security | `minimos` | Pending |
| National Vulnerability Database | `nvd` | Pending |
| Oracle Linux Security | `oracle` | Pending |
| Red Hat Security Data API | `rhel` | Pending |
| SUSE Security OVAL | `sles` | Pending |
| Ubuntu CVE Tracker | `ubuntu` | Pending |
| Wolfi Security | `wolfi` | Pending |
| Exploit Prediction Scoring System | `epss` | Pending; auxiliary enrichment |
| CISA Known Exploited Vulnerabilities | `kev` | Pending; auxiliary enrichment |

The next distribution decision should use an immutable, reviewed snapshot lock per release. Record the Grype version, DB schema, exact URL, SHA-256, build time, provider inventory, and applicable attribution texts in that lock; compare the downloaded archive against it before publication. A fresh compatible snapshot is still needed because Grype's age validation can make dependency scanning incomplete after five days. If the reviewed lock expires before release, refresh and review a new lock rather than silently substituting the newest database. The current build uses the freshest compatible snapshot and only records its identity afterward, so it does not yet implement this policy.

An operator can refresh an installed standalone database with `caphe-standalone tools db-update` when network access is available. A stale database must be treated as incomplete dependency coverage, even if the final finding count is zero. The offline first-run guarantee applies only while the bundled snapshot remains valid under Grype's age rule.
