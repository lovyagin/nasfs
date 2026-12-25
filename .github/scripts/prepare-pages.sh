#!/usr/bin/env bash
set -euo pipefail

verified_docs=$1
snapshot=$2
snapshot_ref=refs/heads/pages-snapshots

version=$(python3 .github/scripts/pages_refs.py "$GITHUB_REF")
revision=$(git rev-parse --verify 'HEAD^{commit}')
if [[ $(cat "$verified_docs/source-revision.txt") != "$revision" ]]; then
  echo "Documentation artifact does not match commit $revision" >&2
  exit 1
fi

python3 docs/check-html.py "$verified_docs"
remote_snapshot=$(git ls-remote origin "$snapshot_ref")
if [[ -n "$remote_snapshot" ]]; then
  git fetch --no-tags origin "$snapshot_ref"
  git worktree add --detach "$snapshot" FETCH_HEAD
else
  git worktree add --detach "$snapshot" HEAD
  git -C "$snapshot" switch --orphan pages-snapshots
fi

if [[ -d "$snapshot/$version" ]]; then
  git -C "$snapshot" rm -qr -- "$version"
fi
mkdir -p "$snapshot/$version"
cp -R "$verified_docs/." "$snapshot/$version/"
# Old snapshots contain a root selector. It now belongs to the deployment copy.
git -C "$snapshot" rm -q --ignore-unmatch -- index.html
git -C "$snapshot" add -f -- "$version"
if ! git -C "$snapshot" diff --cached --quiet; then
  git -C "$snapshot" -c user.name=github-actions -c user.email=41898282+github-actions[bot]@users.noreply.github.com \
    commit -qm "docs: publish ${GITHUB_REF##*/} at $revision"
fi
