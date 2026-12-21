#!/usr/bin/env bash
# Sync docs/ into the GitHub wiki for this repository.
#
# The wiki is a fully generated mirror of docs/: every *.md page is replaced
# by the flattened copy produced by scripts/sync-docs-to-wiki.py, including
# Home.md. Pages created directly on the wiki are removed by a sync.
#
# Authentication:
#   - Local use: the gh CLI must be installed and authenticated
#     (`gh auth status`); the token is taken from `gh auth token`.
#   - CI use: set WIKI_SYNC_TOKEN (the wiki workflow passes
#     secrets.WIKI_TOKEN || github.token). GITHUB_REPOSITORY is used to
#     resolve the target repo when present.
#
# The wiki has no content API, so git remains the transport; gh provides
# authentication, repository resolution, and push-access verification.
set -euo pipefail

usage() {
  cat <<'EOF'
usage: scripts/wiki-sync.sh [--repo OWNER/REPO] [--docs DIR] [--dry-run]

  --repo OWNER/REPO  target repository (default: $GITHUB_REPOSITORY, then
                     the origin remote of the current checkout, then
                     `gh repo view`)
  --docs DIR         docs directory to sync (default: <repo root>/docs)
  --dry-run          generate and stage the wiki copy, print the pending
                     diff, but do not commit or push

Environment:
  WIKI_SYNC_TOKEN    use this token instead of `gh auth token`
EOF
}

repo=""
docs_dir=""
dry_run=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) repo="${2:?--repo requires a value}"; shift 2 ;;
    --docs) docs_dir="${2:?--docs requires a value}"; shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "wiki-sync: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
docs_dir="${docs_dir:-$root/docs}"
[[ -d $docs_dir ]] || { echo "wiki-sync: docs directory not found: $docs_dir" >&2; exit 1; }

token="${WIKI_SYNC_TOKEN:-}"
if [[ -z $token ]]; then
  command -v gh >/dev/null 2>&1 || { echo "wiki-sync: gh CLI not found; install it or set WIKI_SYNC_TOKEN" >&2; exit 1; }
  gh auth status >/dev/null 2>&1 || { echo "wiki-sync: gh is not authenticated; run 'gh auth login' or set WIKI_SYNC_TOKEN" >&2; exit 1; }
  token="$(gh auth token)"
  [[ -n $token ]] || { echo "wiki-sync: gh auth token returned no token" >&2; exit 1; }
fi

if [[ -z $repo ]]; then
  if [[ -n ${GITHUB_REPOSITORY:-} ]]; then
    repo="$GITHUB_REPOSITORY"
  else
    origin_url="$(git -C "$root" remote get-url origin 2>/dev/null || true)"
    case "$origin_url" in
      git@github.com:*.git) repo="${origin_url#git@github.com:}"; repo="${repo%.git}" ;;
      https://github.com/*) repo="${origin_url#https://github.com/}"; repo="${repo%.git}" ;;
    esac
  fi
fi
if [[ -z $repo ]]; then
  if command -v gh >/dev/null 2>&1; then
    repo="$(gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null || true)"
  fi
fi
[[ -n $repo ]] || { echo "wiki-sync: could not resolve OWNER/REPO; pass --repo" >&2; exit 1; }

if [[ -z ${WIKI_SYNC_TOKEN:-} ]] && command -v gh >/dev/null 2>&1; then
  permission="$(gh repo view "$repo" --json viewerPermission -q .viewerPermission 2>/dev/null || true)"
  case "$permission" in
    ADMIN|MAINTAIN|WRITE) ;;
    *) echo "wiki-sync: you do not have push access to $repo (permission: ${permission:-unknown})" >&2; exit 1 ;;
  esac
fi

git_name=""
git_email=""
if [[ -n ${WIKI_SYNC_TOKEN:-} ]]; then
  git_name="caphe-wiki-sync[bot]"
  git_email="caphe-wiki-sync[bot]@users.noreply.github.com"
else
  git_name="$(git config --get user.name || true)"
  git_email="$(git config --get user.email || true)"
  if [[ -z $git_email ]]; then
    gh_login="$(gh api user -q .login 2>/dev/null || echo "caphe-user")"
    git_name="${git_name:-$gh_login}"
    git_email="${gh_login}@users.noreply.github.com"
  fi
fi

docs_commit="$(git -C "$root" rev-parse --short HEAD 2>/dev/null || echo unknown)"
work="$(mktemp -d "${TMPDIR:-/tmp}/caphe-wiki-sync.XXXXXX")"
trap 'rm -rf "$work"' EXIT
wiki="$work/wiki"
url="https://x-access-token:${token}@github.com/${repo}.wiki.git"

if ! remote_head="$(git ls-remote --symref "$url" HEAD 2>&1)"; then
  echo "wiki-sync: cannot access ${repo}.wiki (check repository access):" >&2
  echo "$remote_head" >&2
  exit 1
fi
default_branch="$(printf '%s\n' "$remote_head" | awk '/^ref:/ { sub("refs/heads/", "", $2); print $2 }')"
if [[ -n $default_branch ]]; then
  git clone -q --branch "$default_branch" "$url" "$wiki"
else
  # Brand-new wiki with no commits yet; GitHub wikis default to master.
  mkdir -p "$wiki"
  git -C "$wiki" init -q
  git -C "$wiki" remote add origin "$url"
  default_branch="master"
fi

staging="$work/staging"
mkdir -p "$staging"
python3 "$root/scripts/sync-docs-to-wiki.py" "$docs_dir" "$staging"

find "$wiki" -maxdepth 1 -name '*.md' -delete
cp "$staging"/*.md "$wiki/"

git -C "$wiki" config user.name "$git_name"
git -C "$wiki" config user.email "$git_email"
git -C "$wiki" add -A -- '*.md'

if git -C "$wiki" diff --cached --quiet; then
  echo "wiki already in sync with docs/"
  exit 0
fi

if [[ $dry_run -eq 1 ]]; then
  echo "dry run: pending wiki changes:"
  git -C "$wiki" status --short
  exit 0
fi

git -C "$wiki" commit -q \
  -m "Sync wiki from docs@${docs_commit}" \
  -m "Generated from https://github.com/${repo}/tree/${docs_commit}/docs by scripts/wiki-sync.sh"
git -C "$wiki" push -q "origin" "HEAD:${default_branch}"
echo "synced docs/ to https://github.com/${repo}/wiki (branch ${default_branch})"
