#!/usr/bin/env bash
set -euo pipefail
# Pre-push Go tests scoped to the packages this branch changed.
#
#   go-test-changed.sh           test the changed packages
#   go-test-changed.sh --list    print the changed packages (one per line,
#                                relative to app/, e.g. ./internal/filter)
#                                and run nothing; the pre-push fuzz smoke
#                                uses this to pick its fuzzers
#   go-test-changed.sh --files   print every changed file path and run nothing;
#                                exits 1 when no base can be resolved (the
#                                pre-push snapshot skip fails open on that)
#
# CI's required Go Test job (scripts/ci/go-test.sh) runs the full race suite and
# the production coverage floor. This script is the laptop-side subset. It runs
# without -race, because race builds keep a second full set of build cache.
#
# Base: $SOCKGUARD_PREPUSH_BASE when set, otherwise the origin/dev/* or
# origin/main ref whose merge-base with HEAD is the fewest commits behind HEAD.
# SOCKGUARD_PREPUSH_FULL=1 runs the full go-test.sh instead (coverage floor
# included). Every uncertain path (no usable base, failed diff) fails open to
# the whole module.

mode="run"
case "${1:-}" in
  "") ;;
  --list) mode="list" ;;
  --files) mode="files" ;;
  *)
    echo "usage: go-test-changed.sh [--list|--files]" >&2
    exit 2
    ;;
esac

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${repo_root}"
module_directory="${MODULE_DIRECTORY:-app}"

if [ "${SOCKGUARD_PREPUSH_FULL:-}" = "1" ] && [ "${mode}" != "files" ]; then
  if [ "${mode}" = "list" ]; then
    echo "./..."
    exit 0
  fi
  echo "go-test-changed: SOCKGUARD_PREPUSH_FULL=1, running the full suite" >&2
  exec ./scripts/ci/go-test.sh
fi

merge_base_for() {
  git merge-base "$1" HEAD 2>/dev/null
}

base_ref=""
merge_base=""
if [ -n "${SOCKGUARD_PREPUSH_BASE:-}" ]; then
  base_ref="${SOCKGUARD_PREPUSH_BASE}"
  merge_base="$(merge_base_for "${base_ref}" || true)"
else
  best_count=""
  while IFS= read -r ref; do
    candidate="$(merge_base_for "${ref}" || true)"
    [ -n "${candidate}" ] || continue
    count="$(git rev-list --count "${candidate}..HEAD")"
    if [ -z "${best_count}" ] || [ "${count}" -lt "${best_count}" ]; then
      best_count="${count}"
      base_ref="${ref}"
      merge_base="${candidate}"
    fi
  done < <(git for-each-ref --format='%(refname:short)' 'refs/remotes/origin/dev/*' refs/remotes/origin/main)
fi

run_all() {
  if [ "${mode}" = "files" ]; then
    echo "go-test-changed: $1" >&2
    exit 1
  fi
  echo "go-test-changed: $1, using the whole module" >&2
  if [ "${mode}" = "list" ]; then
    echo "./..."
    exit 0
  fi
  cd "${module_directory}"
  exec go test -count=1 ./...
}

[ -n "${merge_base}" ] || run_all "no usable base ref (set SOCKGUARD_PREPUSH_BASE)"
echo "go-test-changed: base ${base_ref} (merge-base ${merge_base})" >&2

changed_files="$(git diff --name-only "${merge_base}...HEAD")" || run_all "git diff failed"

if [ "${mode}" = "files" ]; then
  [ -z "${changed_files}" ] || printf '%s\n' "${changed_files}"
  exit 0
fi

# Map a changed path to its Go package directory: the nearest ancestor that
# still holds a .go file. Paths whose directory is gone are walked upward the
# same way, and a path with no such ancestor (a deleted package) maps to nothing.
packages=""
gomod_changed=0
while IFS= read -r file; do
  [ -n "${file}" ] || continue
  case "${file}" in
    go.mod | go.sum | "${module_directory}/go.mod" | "${module_directory}/go.sum")
      gomod_changed=1
      continue
      ;;
    "${module_directory}"/*) ;;
    *) continue ;;
  esac
  dir="$(dirname "${file}")"
  # A file under a nested module (app/compat) is not a package of this module,
  # and `go test ./compat` from here fails with "does not contain package".
  # That module has its own CI job.
  nested=0
  probe="${dir}"
  while [ "${probe}" != "${module_directory}" ] && [ "${probe}" != "." ]; do
    if [ -f "${probe}/go.mod" ]; then
      nested=1
      break
    fi
    probe="$(dirname "${probe}")"
  done
  [ "${nested}" -eq 0 ] || continue
  while [ "${dir}" != "${module_directory}" ] && [ "${dir}" != "." ]; do
    if [ -d "${dir}" ] && compgen -G "${dir}/*.go" >/dev/null; then
      break
    fi
    dir="$(dirname "${dir}")"
  done
  if [ "${dir}" = "${module_directory}" ] && ! compgen -G "${dir}/*.go" >/dev/null; then
    continue
  fi
  [ "${dir}" != "." ] || continue
  rel="./${dir#"${module_directory}"}"
  rel="${rel#./}"
  rel="./${rel#/}"
  [ "${rel}" != "./" ] || rel="."
  case "
${packages}
" in
    *"
${rel}
"*) ;;
    *) packages="${packages:+${packages}
}${rel}" ;;
  esac
done <<<"${changed_files}"

# Drop directories that Go says have no files under the default tags
# (tagged-only integration packages are compiled by the go-tagged-compile
# hook). Any other go list outcome, including a failure to run go at all, keeps
# the package: if buildability can't be determined, test it.
buildable=""
if [ -n "${packages}" ]; then
  while IFS= read -r pkg; do
    list_err="$(cd "${module_directory}" && go list "${pkg}" 2>&1 >/dev/null)" || true
    case "${list_err}" in
      *"build constraints exclude all Go files"*) continue ;;
    esac
    buildable="${buildable:+${buildable}
}${pkg}"
  done < <(printf '%s\n' "${packages}" | sort)
fi

if [ "${mode}" = "list" ]; then
  [ -z "${buildable}" ] || printf '%s\n' "${buildable}"
  exit 0
fi

if [ -z "${buildable}" ] && [ "${gomod_changed}" -eq 0 ]; then
  echo "go-test-changed: no Go package changes since ${base_ref}, skipping Go tests" >&2
  exit 0
fi

cd "${module_directory}"
if [ -n "${buildable}" ]; then
  echo "go-test-changed: packages:" >&2
  printf '%s\n' "${buildable}" | sed 's/^/  /' >&2
  # shellcheck disable=SC2086 # newline-separated package list, word-split on purpose
  go test -count=1 ${buildable}
else
  echo "go-test-changed: no Go package changes since ${base_ref}" >&2
fi

if [ "${gomod_changed}" -eq 1 ]; then
  echo "go-test-changed: go.mod/go.sum changed, compiling every package" >&2
  go test -run='^$' ./...
fi
