#!/usr/bin/env bash
#
# Copyright 2026 Hewlett Packard Enterprise Development LP.
# SPDX-License-Identifier: MIT
#
# Checks that every place TAS states its version agrees, that the pytools are
# pinned at the same tags everywhere, and that docs/COMPATIBILITY.md has a row
# for the current version. On a tag build (or with a tag argument) the tag must
# match as well. Run it before opening a release PR; CI runs it on every push.
#
# Usage: scripts/check_versions.sh [vX.Y.Z]
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
fail() { echo "error: $*" >&2; status=1; }

# ── TAS version ───────────────────────────────────────────────────────────
where=()
value=()
add() { where+=("$1"); value+=("${2:-<missing>}"); }

add "pyproject.toml"              "$(sed -n 's/^version = "\([^"]*\)".*/\1/p' pyproject.toml | head -1)"
add "tas/config.py"               "$(sed -n 's/^[[:space:]]*TAS_VERSION = "\([^"]*\)".*/\1/p' tas/config.py)"
add "config/tas_config.yaml"      "$(sed -n 's/^#\?TAS_VERSION: "\([^"]*\)".*/\1/p' config/tas_config.yaml)"
add "docs/CONFIG.md"              "$(sed -n 's/^| TAS_VERSION | str | `"\([^"]*\)"`.*/\1/p' docs/CONFIG.md)"
add "README.md (/version example)" "$(sed -n 's/^# {"version": "\([^"]*\)"}.*/\1/p' README.md | head -1)"
add "CHANGELOG.md (newest entry)" "$(sed -n 's/^## \[\([0-9][^]]*\)\].*/\1/p' CHANGELOG.md | head -1)"

tag=${1:-}
if [[ -z "$tag" && "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
    tag=$GITHUB_REF_NAME
fi
if [[ -n "$tag" ]]; then
    add "tag ${tag}" "${tag#v}"
fi

version=${value[0]}
echo "TAS version:"
for i in "${!where[@]}"; do
    printf '  %-30s %s\n' "${where[$i]}" "${value[$i]}"
    [[ "${value[$i]}" == "$version" ]] || fail "${where[$i]} has '${value[$i]}', expected '${version}'"
done
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.+][0-9A-Za-z.+-]*)?$ ]]; then
    fail "pyproject.toml version '${version}' is not X.Y.Z"
fi

# ── pytools pins ──────────────────────────────────────────────────────────
echo "pytools pins:"
quickrun=$(sed -n 's/^PYTOOLS_VERSION="\${PYTOOLS_VERSION:-\([^}]*\)}".*/\1/p' scripts/quickrun.sh)
printf '  %-30s %s\n' "scripts/quickrun.sh" "${quickrun:-<missing>}"

row=$(grep -m1 "^| ${version} |" docs/COMPATIBILITY.md || true)
[[ -n "$row" ]] || fail "docs/COMPATIBILITY.md has no row for TAS ${version}"

column=3  # first pytools column of the docs/COMPATIBILITY.md release table
for tool in sev_pytools tdx_pytools nvidia_pytools; do
    pins=$(grep -ho "git clone .*--branch [^ ]* .*/${tool}\.git" README.md .github/workflows/python.yml \
        | sed 's/.*--branch \([^ ]*\) .*/\1/' | sort -u)
    printf '  %-30s %s\n' "${tool}" "$(tr '\n' ' ' <<<"${pins:-<missing>}")"
    if [[ -z "$pins" ]]; then
        fail "${tool}: no 'git clone --branch' pin found in README.md or .github/workflows/python.yml"
        continue
    fi
    if [[ $(wc -l <<<"$pins") -ne 1 ]]; then
        fail "${tool}: README.md and .github/workflows/python.yml pin different tags"
        continue
    fi
    [[ "$pins" == "$quickrun" ]] || fail "${tool}: pinned at ${pins}, but scripts/quickrun.sh installs ${quickrun:-<missing>}"
    if [[ -n "$row" ]]; then
        matrix=$(awk -F'|' -v c="$column" '{gsub(/ /, "", $c); print $c}' <<<"$row")
        [[ "v${matrix}" == "$pins" ]] || fail "${tool}: docs/COMPATIBILITY.md row ${version} says ${matrix}, pinned at ${pins}"
    fi
    column=$((column + 1))
done

if [[ $status -eq 0 ]]; then
    echo "ok: TAS ${version}"
fi
exit $status
