#!/usr/bin/env bash
# Release notes for one agent tag, from the commits since the previous
# agent/v* tag that touch the agent or the shared protocol, including the
# commits of merged branches (not only the merge commits).
#
#   agent-changelog.sh <tag-or-rev> [owner/repo]
#
# Conventional-commit subjects are grouped by type; `type!:` or a
# "BREAKING CHANGE:" footer lands under Breaking changes. Merge commits are
# listed separately as merged branches / pull requests.
set -euo pipefail
(( BASH_VERSINFO[0] >= 4 )) || { echo "needs bash >= 4 (macOS: brew install bash)" >&2; exit 1; }

tag=${1:?usage: agent-changelog.sh <tag-or-rev> [owner/repo]}
repo=${2:-${GITHUB_REPOSITORY:-leros1337/silo}}
paths=(agent proto)

git rev-parse --verify --quiet "$tag^{commit}" >/dev/null || { echo "unknown revision: $tag" >&2; exit 1; }
prev=$(git describe --tags --abbrev=0 --match 'agent/v*' "$tag^" 2>/dev/null || true)
if [[ -n "$prev" ]]; then range="$prev..$tag"; else range="$tag"; fi

order=(breaking feat fix perf security refactor docs test build ci chore other)
declare -A title=(
	[breaking]="Breaking changes" [feat]="Features" [fix]="Bug fixes" [perf]="Performance"
	[security]="Security" [refactor]="Refactoring" [docs]="Documentation" [test]="Tests"
	[build]="Build" [ci]="CI" [chore]="Chores" [other]="Other changes"
)
declare -A section=()

re='^([a-z]+)(\(([^)]*)\))?(!)?: (.+)$'
while IFS=$'\x1f' read -r sha subject; do
	[[ -n "$sha" ]] || continue
	short=${sha:0:7}
	type=other scope="" desc=$subject bang=""
	if [[ "$subject" =~ $re ]]; then
		type=${BASH_REMATCH[1]} scope=${BASH_REMATCH[3]} bang=${BASH_REMATCH[4]} desc=${BASH_REMATCH[5]}
	fi
	[[ -n "${title[$type]:-}" ]] || type=other
	line="- ${scope:+**$scope:** }$desc ($short)"
	if [[ -n "$bang" ]] || git show -s --format=%b "$sha" | grep -q '^BREAKING[ -]CHANGE:'; then
		section[breaking]+="$line"$'\n'
	fi
	section[$type]+="$line"$'\n'
done < <(git log --no-merges --format='%H%x1f%s' "$range" -- "${paths[@]}")

merged=""
while IFS=$'\x1f' read -r sha subject; do
	[[ -n "$sha" ]] || continue
	git diff --quiet "$sha^1" "$sha" -- "${paths[@]}" && continue # branch did not touch the agent
	if [[ "$subject" =~ ^Merge\ pull\ request\ \#([0-9]+)\ from\ ([^ ]+) ]]; then
		pr=${BASH_REMATCH[1]} branch=${BASH_REMATCH[2]}
		body=$(git show -s --format=%b "$sha" | sed -n '/./{p;q;}')
		merged+="- #$pr ${body:-$branch} (\`$branch\`)"$'\n'
	else
		merged+="- $subject (${sha:0:7})"$'\n'
	fi
done < <(git log --merges --first-parent --format='%H%x1f%s' "$range")

echo "## silo-agent ${tag#agent/v}"
echo
if [[ -n "$prev" ]]; then echo "Changes since \`$prev\`."; else echo "First agent release."; fi
any=""
for t in "${order[@]}"; do
	[[ -n "${section[$t]:-}" ]] || continue
	any=1
	printf '\n### %s\n\n%s' "${title[$t]}" "${section[$t]}"
done
[[ -n "$any" ]] || printf '\nNo agent changes.\n'
if [[ -n "$merged" ]]; then printf '\n### Merged branches\n\n%s' "$merged"; fi
if [[ -n "$prev" ]]; then
	printf '\n**Full diff:** https://github.com/%s/compare/%s...%s\n' "$repo" "$prev" "$tag"
fi
cat <<NOTES

### Install

- macOS / Linux (Homebrew): \`brew install leros1337/tap/silo-agent\`
- Windows: \`winget install leros1337.SiloAgent\`
- Existing install (any platform): \`silo-agent update\`

### Verify

\`\`\`sh
gh attestation verify silo-agent_${tag#agent/v}_linux_amd64.tar.gz --repo $repo \\
  --signer-workflow $repo/.github/workflows/agent-release.yml
sha256sum --ignore-missing -c checksums.txt
\`\`\`

\`checksums.txt.sig\` is the ed25519 signature \`silo-agent update\` checks.
NOTES
