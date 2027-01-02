#!/usr/bin/env bash
# Emit the Gremlins mutation-testing matrix as JSON for
# .github/workflows/quality-mutation-monthly.yml.
#
# Every package under app/internal, at any depth, that has both product
# code (a non-test .go file) and a test file is included. Large packages
# are split into legs with disjoint sets of mutable files. Packages with no tests have
# no covered lines, so Gremlins would report 0 mutants and only pad the
# report count. Test-fixture packages are excluded by name below: they
# exist to support other packages' tests, so mutating them is noise.
#
# Deriving the matrix here instead of hardcoding it in the workflow means
# a new package is mutation-tested the month it lands, and the badge's
# expected-report count can never drift from the matrix.
#
# Package paths are repo-root relative (./app/internal/<pkg>): the Go module
# root is the repo root, and `gremlins unleash` resolves the module from the
# current directory rather than walking up for go.mod, so the workflow runs
# it from the root.
#
# Output (single line), shaped for `strategy.matrix: ${{ fromJSON(...) }}`.
# Only the `include` key: GitHub reads any other top-level key as a
# matrix dimension, and a scalar there makes the job fail to expand.
#   {"include":[{"name":"admin","package":"./app/internal/admin"},...]}
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${repo_root}/app"

fixture_packages="contract testcert testhelp"

names=()
# Recursive: a package can sit at any depth under internal/ (buildkitproto
# has ten generated sub-packages today). testdata trees are never packages.
# `find -print0 | sort -z` keeps the order deterministic across filesystems;
# the read loop avoids mapfile, which macOS's bash 3.2 lacks.
while IFS= read -r -d '' dir; do
  rel="${dir#internal/}"
  case "${rel}" in
    */testdata | */testdata/* | testdata | testdata/*) continue ;;
  esac
  # Matrix name: the path with / turned into -, so admin stays admin and
  # buildkitproto/pb becomes buildkitproto-pb. The badge job strips the
  # artifact prefix and run id and never re-derives the path from it.
  name="${rel//\//-}"

  case " ${fixture_packages} " in
    *" ${rel} "*) continue ;;
  esac

  has_src=0
  has_test=0
  for f in "${dir}"/*.go; do
    [ -e "${f}" ] || continue
    case "${f}" in
      *_test.go) has_test=1 ;;
      *) has_src=1 ;;
    esac
  done
  if [ "${has_src}" -eq 1 ] && [ "${has_test}" -eq 1 ]; then
    names+=("${name}:${rel}")
  fi
done < <(find internal -mindepth 1 -type d -print0 | sort -z)

if [ "${#names[@]}" -eq 0 ]; then
  echo "::error::mutation matrix is empty -- no package under app/internal has both source and tests" >&2
  exit 1
fi

# Built with jq, not printf string concatenation: a directory name holding
# a `"` or `{` would otherwise land unescaped in the JSON and could inject
# extra `include` entries. jq -n --arg quotes each field safely; jq -s then
# wraps the one-entry-per-line stream into the single {"include": [...]}
# object GitHub reads as the matrix.
shard_package() {
  local package_name="$1" package_dir="$2" shard_count="$3" source_file basename lines
  for source_file in "internal/${package_dir}"/*.go; do
    case "${source_file}" in *_test.go) continue ;; esac
    basename="${source_file##*/}"
    # These names become Gremlins regex alternatives. Escape dots in jq below
    # and fail loudly on other characters instead of misassigning source files.
    if [[ ! ${basename} =~ ^[[:alnum:]_.-]+$ ]]; then
      echo "::error::unsupported mutation shard source name: ${source_file}" >&2
      return 1
    fi
    lines=$(wc -l <"${source_file}")
    printf '%d\t%s\n' "${lines//[[:space:]]/}" "${basename}"
  done | jq -R -s -c --arg name "${package_name}" --arg package "./app/internal/${package_dir}" \
    --argjson shards "${shard_count}" '
      split("\n") | map(select(length > 0) | split("\t") | {lines: (.[0] | tonumber), file: .[1]})
      | sort_by([-.lines, .file]) as $files
      | reduce $files[] as $file (
          [range([($files | length), $shards] | min) | {index: ., lines: 0, files: []}];
          (min_by([.lines, .index]).index) as $target
          | .[$target] |= (.lines += $file.lines | .files += [$file.file])
        )
      | .[] | . as $shard
      | {
          name: ($name + "-" + (($shard.index + 1) | tostring)),
          package: $package,
          exclude_files: (
            [$files[].file | select(. as $file | $shard.files | index($file) | not) | gsub("[.]"; "[.]")]
            | if length == 0 then "" else "(^|/)(" + join("|") + ")$" end
          )
        }
    '
}

entries=""
for entry_spec in "${names[@]}"; do
  name="${entry_spec%%:*}"
  rel="${entry_spec#*:}"
  # Approximate mutation work with source lines. Largest files are placed first
  # into the least-loaded shard, with deterministic filename and shard ties.
  # January's filter legs finished roughly 25–44% of their mutants in 3 hours.
  # Allow more headroom for filter than for cmd/config, which also lost runners.
  case "${rel}" in
    cmd | config) entry=$(shard_package "${name}" "${rel}" 6) ;;
    filter) entry=$(shard_package "${name}" "${rel}" 12) ;;
    *)
      entry=$(jq -n --arg name "${name}" --arg package "./app/internal/${rel}" '{name: $name, package: $package}')
      ;;
  esac
  entries="${entries}${entry}"$'\n'
done
matrix=$(printf '%s' "${entries}" | jq -c -s '{include: .}')

# MUTATION_ONLY is an optional comma-separated list of legs or package
# names. A package name selects all of its legs, so "cmd" still covers the
# entire package and "cmd-1" runs just the first shard.
only="${MUTATION_ONLY:-}"
only="${only//[[:space:]]/}"
if [ -n "${only}" ]; then
  wanted=$(printf '%s' "${only}" | jq -R -c 'split(",") | map(select(length > 0))')
  if [ "$(printf '%s' "${wanted}" | jq 'length')" -eq 0 ]; then
    echo "::error::MUTATION_ONLY named no legs" >&2
    exit 1
  fi
  matrix=$(printf '%s' "${matrix}" | jq -c --argjson wanted "${wanted}" '
    def selectors: [.name, (.package | ltrimstr("./app/internal/") | gsub("/"; "-"))];
    ([.include[] | selectors[]] | unique) as $available
    | ($wanted - $available) as $unknown
    | if ($unknown | length) > 0 then
        error("unknown mutation leg(s): \($unknown | unique | join(", ")). Available legs and packages: \($available | join(", "))")
      else
        .include |= map(select(any(selectors[]; . as $name | $wanted | index($name))))
      end
  ')
fi

printf '%s\n' "${matrix}"
