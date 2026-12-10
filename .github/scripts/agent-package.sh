#!/usr/bin/env bash
# Package CI binaries into release archives (GNU tar/gzip/zip, Linux runner).
#
#   agent-package.sh <version> <bin-root> <out-dir>
#
# <bin-root>/bin-<os>-<arch>/ holds silo-agent (and silo-agentw.exe on
# Windows, the notification helper SiloAgent.app on macOS). Archives are flat (no top-level folder) and reproducible: sorted
# entries, fixed owner, mtime = the tagged commit's time.
set -euo pipefail
(( BASH_VERSINFO[0] >= 4 )) || { echo "needs bash >= 4 (macOS: brew install bash)" >&2; exit 1; }

version=${1:?version} bin_root=${2:?bin root} out=${3:?out dir}
root=$(git rev-parse --show-toplevel)
epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
mkdir -p "$out"
out=$(cd "$out" && pwd)

shopt -s nullglob
dirs=("$bin_root"/bin-*)
(( ${#dirs[@]} )) || { echo "no $bin_root/bin-* directories" >&2; exit 1; }

for dir in "${dirs[@]}"; do
	osarch=${dir##*/bin-}
	os=${osarch%%-*} arch=${osarch#*-}
	name="silo-agent_${version}_${os}_${arch}"
	stage=$(mktemp -d)
	cp "$dir"/silo-agent* "$stage/"
	cp "$root/LICENSE" "$stage/LICENSE"
	cp "$root/agent/README.md" "$stage/README.md"
	chmod 0755 "$stage"/silo-agent*   # artifact upload drops the executable bit
	chmod 0644 "$stage/LICENSE" "$stage/README.md"
	if [[ "$os" == darwin ]]; then
		app="$stage/SiloAgent.app"
		[[ -f "$dir/SiloAgent.app/Contents/MacOS/silo-notify" ]] || { echo "$dir: no SiloAgent.app (make darwin-$arch builds it)" >&2; exit 1; }
		cp -R "$dir/SiloAgent.app" "$app"
		find "$app" -type d -exec chmod 0755 {} +
		find "$app" -type f -exec chmod 0644 {} +
		chmod 0755 "$app"/Contents/MacOS/*
	fi
	find "$stage" -mindepth 1 -exec touch -h -d "@$epoch" {} +
	mapfile -t files < <(cd "$stage" && ls | LC_ALL=C sort)
	if [[ "$os" == windows ]]; then
		[[ -f "$stage/silo-agent.exe" && -f "$stage/silo-agentw.exe" ]] || { echo "$dir: need silo-agent.exe and silo-agentw.exe" >&2; exit 1; }
		(cd "$stage" && TZ=UTC zip -X -q "$out/$name.zip" "${files[@]}")
	else
		[[ -f "$stage/silo-agent" ]] || { echo "$dir: no silo-agent" >&2; exit 1; }
		tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
			-C "$stage" -cf - "${files[@]}" | gzip -9n > "$out/$name.tar.gz"
	fi
	rm -rf "$stage"
	echo "packaged $name"
done
