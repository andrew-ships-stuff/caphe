# Documentation and wiki sync

`docs/` in this repository is the versioned source of truth for Caphe's durable documentation. The GitHub wiki at <https://github.com/andrew-ships-stuff/caphe/wiki> is a generated mirror of `docs/`: every wiki page is produced by `scripts/sync-docs-to-wiki.py`, and manual wiki edits are replaced on the next sync. Edit `docs/`, open a pull request, and let the automation publish.

## How the sync works

`scripts/sync-docs-to-wiki.py` flattens the `docs/` tree into wiki working-copy pages:

- Each regular `docs/<name>.md` becomes wiki page `<name>`. Nested directories become hyphenated page names (`guides/deep.md` → `guides-deep`), because GitHub wikis have no folders.
- Relative links between `docs/` pages are rewritten to the flattened wiki page names, including fragments. External absolute URLs and in-page anchors are left untouched, so documentation should link other docs with relative `.md` paths and everything else with absolute URLs.
- `docs/home.md` becomes the wiki `Home.md` landing page, and `docs/sidebar.md` becomes the wiki-wide `_Sidebar.md`. Both are ordinary Markdown sources; links to other docs are rewritten like links on every other page.
- If `docs/home.md` is absent, `Home.md` falls back to a generated table of contents using each page's first-level heading.

The wiki is fully replaced on every sync: pages that exist only on the wiki, including a hand-written `Home.md`, are deleted. Anything worth keeping must live in `docs/` first.

## Automatic sync on merge

`.github/workflows/wiki.yml` runs on every push to `main` (which includes merged pull requests) and on manual `workflow_dispatch`. It:

1. Checks out the repository.
2. Runs `scripts/wiki-sync.sh` with `WIKI_SYNC_TOKEN` set to `secrets.WIKI_TOKEN` when defined, otherwise the workflow's `GITHUB_TOKEN`.
3. Pushes only when the generated pages differ from the current wiki; otherwise it reports the wiki is already in sync.

The job declares `permissions: contents: write`, which is what allows the default `GITHUB_TOKEN` to push to the wiki repository. A `WIKI_TOKEN` secret is optional; it exists only if you want sync commits attributed to a dedicated credential instead of `github-actions[bot]`. The workflow commits with a message referencing the `docs/` commit it was generated from.

## Manual sync

Contributors with push access sync locally with the `gh` CLI providing authentication:

```bash
gh auth login        # once
make wiki-sync       # or: bash scripts/wiki-sync.sh
```

The script resolves the target repository from `$GITHUB_REPOSITORY`, the `origin` remote, or `gh repo view`, verifies your push access through the GitHub API, clones the wiki's default branch, regenerates the pages, and pushes only when something changed. Useful options and overrides:

```bash
bash scripts/wiki-sync.sh --dry-run        # show the pending wiki diff; push nothing
bash scripts/wiki-sync.sh --repo OWNER/REPO
bash scripts/wiki-sync.sh --docs DIR       # sync an alternative docs directory
WIKI_SYNC_TOKEN=... bash scripts/wiki-sync.sh   # use an explicit token instead of gh
```

The wiki has no content API, so git is always the transport; `gh` supplies the token, repository resolution, and the push-access check. If a sync reports a permission error, confirm your account can write to the repository and that the wiki's default branch has not diverged.

## Adding a page

1. Create `docs/<topic>.md` with a level-one heading (used as the wiki page title).
2. Link it from related pages and from the README when it is user-facing.
3. The next merge to `main` publishes it; use `make wiki-sync --dry-run` beforehand to preview the result.
