---
name: caphe-pr-readiness
description: Review a Caphe change or prepare its pull request for review by checking code contracts, docs, attribution, and required gates.
---

# Review readiness

Read `AGENTS.md` and the relevant `docs/` guides. Compare the branch with `main`, inspect the changed trust boundaries, and look for behavior not covered by meaningful tests. Check negative paths as well as success: malformed lock or scanner data, missing tools, tenant mismatch, stale lease, corrupt artifacts, and LLM evidence fabrication when applicable.

Check that `docs/roadmap.md`, `docs/cli.md`, README, and the site describe what the branch actually ships. Run the gates required by `AGENTS.md` and the extra targeted tests for touched areas. For GitHub Actions changes, use actionlint. Treat a skipped check as skipped, not passed; wait for required CI and inspect failures before marking a draft ready.

Verify the branch links a tracked issue or Discussion and has the active milestone. Keep the PR description concrete: behavior, validation, and remaining operational or rights gates. Do not merge or publish as part of readiness unless the user separately asks. Report the PR, branch, issue, milestone, checks, and unresolved risks.
