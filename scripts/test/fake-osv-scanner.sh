#!/usr/bin/env bash
#
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Pavan Jayashrinath
# SPDX-FileCopyrightText: 2025,2026 ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG, Cologne
# SPDX-FileCopyrightText: Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
#
# License: All content is licensed under the terms of the <Apache 2.0>
# Developed on: Debian 13.x; macOS Sequoia (x86_64 and arm64, Homebrew Bash)
# Tested on:    Debian 13.x; macOS Sequoia (x86_64 and arm64, Homebrew Bash)
#
# ndaal Bash Boilerplate — strict mode, signal handling, deterministic env.
# Designed for Bash >= 4.4 on Linux (Debian 12/13) and macOS (Homebrew Bash).
#
# @file fake-osv-scanner.sh
# @brief Stand-in for osv-scanner in tests.
# @description
#   Prints an osv-scanner style JSON report with one vulnerable package per SBOM
#   passed as `-L <sbom>`, and exits 1 like osv-scanner does when it finds
#   vulnerabilities. It takes no options of its own: the arguments are those of
#   `osv-scanner scan`.
#
#   Environment:
#
#   - `FAKE_IDS`: space-separated advisory ids to report.
#   - `FAKE_PKG`: package as `name@version`, default `lodash@4.17.20`, which is
#     in no fixture.

# ---------------------------------------------------------------------------
# Bash version check + auto-reexec into Homebrew bash on macOS — MUST be
# FIRST, before any 4.4+ feature is used.
#
# Linux (Debian 12 bookworm): bash 5.2  (system default)
# Linux (Debian 13 trixie):   bash 5.2  (system default)
# macOS (system bash):        bash 3.2.57  (Apple, GPLv2-frozen) — INCOMPATIBLE
# macOS (Homebrew):           bash >= 5.x  — works
#
# We require 4.4 specifically for `shopt -s inherit_errexit`.  When the
# current bash is too old we transparently re-exec into Homebrew bash so
# `bash script.sh` and `./script.sh` Just Work on macOS without forcing
# the operator to point at /opt/homebrew/bin/bash or /usr/local/bin/bash
# every time.  Falls through to the explicit error only when no modern
# bash is on disk.
#
# Everything in this block must be bash-3.2-compatible — it runs in the
# old interpreter.
# ---------------------------------------------------------------------------
if ((BASH_VERSINFO[0] < 4)) \
	|| { ((BASH_VERSINFO[0] == 4)) && ((BASH_VERSINFO[1] < 4)); }; then
	# Guard against an infinite re-exec loop: only attempt the re-exec
	# the FIRST time the script runs.  If the re-exec target is itself
	# too old, fall through to the human error message below.
	if [[ -z "${NDAAL_BASH_REEXEC_GUARD:-}" ]]; then
		for ndaal_cand in \
			/opt/homebrew/bin/bash \
			/usr/local/bin/bash \
			"${HOMEBREW_PREFIX:+${HOMEBREW_PREFIX}/bin/bash}"; do
			if [[ -n "${ndaal_cand}" && -x "${ndaal_cand}" ]]; then
				# shellcheck disable=SC2016  # intentional: ${BASH_VERSINFO[0]} must expand inside the candidate bash, not here
				ndaal_cand_major="$("${ndaal_cand}" -c \
					'printf "%s" "${BASH_VERSINFO[0]}"' 2> /dev/null \
					|| printf "%s" 0)"
				if [[ "${ndaal_cand_major}" =~ ^[0-9]+$ ]] \
					&& ((ndaal_cand_major >= 4)); then
					export NDAAL_BASH_REEXEC_GUARD=1
					exec "${ndaal_cand}" "${BASH_SOURCE[0]}" "${@}"
				fi
			fi
		done
	fi
	# No glyph here: this is the pre-bootstrap path.  It can run under bash
	# 3.2, BEFORE the emoji gate below has been evaluated, so there is no
	# NDAAL_MARK_FAIL to interpolate.  The "Error:" label carries the meaning.
	printf "Error: bash >= 4.4 required (have %s).\n" "${BASH_VERSION}" >&2
	# Capture uname separately (SC2312) — never inline a command in [[ ]]
	# under enable=all because errexit cannot see the return value.
	ndaal_kernel="$(uname -s)"
	if [[ "${ndaal_kernel}" == "Darwin" ]]; then
		printf "  On macOS Apple ships bash 3.2 — install a current Bash via Homebrew:\n" >&2
		printf "    brew install bash\n" >&2
		printf "  After install the script auto-detects /opt/homebrew/bin/bash\n" >&2
		printf "  or /usr/local/bin/bash and re-execs into it on the next run.\n" >&2
	fi
	exit 1
fi

# ---------------------------------------------------------------------------
# Strict mode
# ---------------------------------------------------------------------------
set -o errexit  # Exit on error
set -o errtrace # ERR trap fires in functions, subshells, and command
# substitutions — REQUIRED for ndaal_on_error to work.
# Without this, errors inside functions are invisible to
# the trap handler.
set -o nounset  # Exit on undefined variables
set -o pipefail # Exit on pipe failures

# xtrace is DELIBERATELY OFF. Echoes every command to stderr including
# expanded variables — a known secret-leakage vector (auth tokens in URLs,
# API keys in env vars, paths revealing internal layout). Enable per-run
# only via environment, never in source:
#     DEBUG=1 ./script.sh    →    [[ "${DEBUG:-0}" -eq 1 ]] && set -o xtrace
# set -o xtrace

# ---------------------------------------------------------------------------
# Deterministic execution environment
# ---------------------------------------------------------------------------
# Safe field separator — prevents word-splitting on spaces in filenames.
# nosemgrep: ifs-tampering
IFS=$'\n\t'

# ---------------------------------------------------------------------------
# Emoji capability gate — skills/documentation-emoji Rule 4.
# ---------------------------------------------------------------------------
# MUST be computed HERE, before LC_ALL is forced to C below. The operator's
# inherited locale is the only evidence of what their terminal can render;
# once `export LC_ALL=C` runs, a UTF-8 test would be false on every host and
# the emoji would be dead code rather than gated code.
#
# The Info banner writes to STDERR, so the TTY test is on fd 2 — testing fd 1
# would gate the banner on a stream it never uses, and would turn emoji OFF
# whenever stdout alone is piped.
#
# All four conditions from Rule 4 must hold, plus two explicit off-switches.
# NDAAL_MARK_OK is the ONLY thing that varies; the text label is always present,
# because an emoji is an addition to a label, never a replacement for one.
ndaal_inherited_locale="${LC_ALL:-${LANG:-}}"

# --no-emoji is matched by EXACT scan over "$@", never by the tempting
# one-liner [[ " $* " == *" --no-emoji "* ]].  Two reasons, both bugs:
#   1. $* joins on the FIRST CHARACTER OF IFS, and this template has already
#      set IFS=$'\n\t' above -- so the space-delimited pattern can never
#      match and the flag would be silently dead.
#   2. A substring test also fires on an unrelated argument that merely
#      CONTAINS the text (e.g. a filename "notes --no-emoji draft.txt").
ndaal_no_emoji=0
for ndaal_arg in "$@"; do
	if [[ "${ndaal_arg}" == "--no-emoji" ]]; then
		ndaal_no_emoji=1
		break
	fi
done

NDAAL_MARK_OK='[ok]'
NDAAL_MARK_FAIL='[fail]'
NDAAL_MARK_WARN='[warn]'
NDAAL_MARK_SKIP='[skip]'
if [[ -t 2 ]] \
	&& [[ "${ndaal_inherited_locale}" == *[Uu][Tt][Ff]* ]] \
	&& [[ "${TERM:-dumb}" != "dumb" ]] \
	&& [[ -z "${NO_COLOR:-}" ]] \
	&& [[ -z "${NDAAL_NO_EMOJI:-}" ]] \
	&& ((ndaal_no_emoji == 0)); then
	NDAAL_MARK_OK='✅'
	NDAAL_MARK_FAIL='❌'
	NDAAL_MARK_WARN='⚠️'
	NDAAL_MARK_SKIP='⊘'
fi
readonly NDAAL_MARK_OK NDAAL_MARK_FAIL NDAAL_MARK_WARN NDAAL_MARK_SKIP
unset ndaal_inherited_locale ndaal_no_emoji ndaal_arg

# Deterministic locale and timezone — critical for security tooling so that
# command output (sort, awk, date, find) is byte-parsable and timestamps
# are unambiguous (no DST surprises). Aligns with bats setup_suite which
# also sets LC_ALL=C so direct execution matches test-harness execution.
export LC_ALL=C
export LANG=C
export LC_COLLATE=C
export TZ=UTC

# Restrictive file creation mask: new files get 600, dirs 700.
# Belt-and-suspenders with mktemp which already creates 0700 dirs.
umask 077

# ---------------------------------------------------------------------------
# Defensive Bash options
# ---------------------------------------------------------------------------
shopt -s nullglob        # Unmatched globs expand to nothing, not the literal pattern.
shopt -s shift_verbose   # `shift` past end-of-args is a fatal error, not a no-op.
shopt -s inherit_errexit # Bash 4.4+. Closes the set -e cmd-sub silent-failure gap.

# ---------------------------------------------------------------------------
# Robust signal handling and cleanup
# ---------------------------------------------------------------------------
# NDAAL_CLEANUP_DONE: idempotency guard so cleanup runs exactly once.
declare -i NDAAL_CLEANUP_DONE=0

# Single root for all temp state — one rm -rf cleans everything.
NDAAL_TMPDIR="$(mktemp -d -- "${TMPDIR:-/tmp}/ndaal.${0##*/}.XXXXXXXXXX")"
readonly NDAAL_TMPDIR
export NDAAL_TMPDIR

# Cleanup function — idempotent, signal-safe, exit-status-preserving.
# A function reached only through a trap (or by name) is one finding with two
# codes: shellcheck 0.10 (Debian 13) reports SC2317 on its body, 0.11 reports
# SC2329. The bundled .shellcheckrc disables both; a repository whose config
# enables them needs both named here, or the gate fails on one of the versions.
# shellcheck disable=SC2317,SC2329  # invoked via `trap ... EXIT`
ndaal_cleanup() {
	local -i rc=$?
	if ((NDAAL_CLEANUP_DONE != 0)); then
		return "${rc}"
	fi
	NDAAL_CLEANUP_DONE=1
	set +e
	if [[ -d "${NDAAL_TMPDIR:-}" ]]; then
		rm -r -f -v -- "${NDAAL_TMPDIR}" > /dev/null 2>&1 || true
	fi
	trap - EXIT HUP INT QUIT TERM ERR
	exit "${rc}"
}

# Error trap — fires on any command failure under errexit.
# shellcheck disable=SC2317,SC2329  # invoked via `trap ... ERR`
ndaal_on_error() {
	local -i rc=$?
	local line="${BASH_LINENO[0]:-?}"
	local src="${BASH_SOURCE[1]:-${0}}"
	local cmd="${BASH_COMMAND:-?}"
	printf "Error: %s %s:%s: command failed (exit=%d): %s\n" \
		"${NDAAL_MARK_FAIL}" "${src}" "${line}" "${rc}" "${cmd}" >&2
	return "${rc}"
}

# Install traps. SINGLE QUOTES on the trap body (SC2064) — variables in
# the body must expand when the signal fires, not now.
trap 'ndaal_cleanup' EXIT
trap 'ndaal_on_error' ERR
trap 'exit 129' HUP  # SIGHUP  — terminal disconnect
trap 'exit 130' INT  # SIGINT  — Ctrl-C
trap 'exit 131' QUIT # SIGQUIT — Ctrl-Backslash
trap 'exit 143' TERM # SIGTERM — kill default

# ---------------------------------------------------------------------------
# Script body starts here.
# ---------------------------------------------------------------------------
SCRIPT_NAME="${0##*/}"
readonly SCRIPT_NAME

SCRIPT_PATH="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" > /dev/null 2>&1 && pwd -P)"
readonly SCRIPT_PATH

SCRIPT_PATH_WITH_NAME="${SCRIPT_PATH}/${SCRIPT_NAME}"
readonly SCRIPT_PATH_WITH_NAME

# Adjust the relative path (`../..`, `../../..`) to match where the script
# actually lives. `..` is correct for scripts at <repo>/scripts/.
REPO_ROOT="$(git -C "${SCRIPT_PATH}" rev-parse --show-toplevel 2> /dev/null || true)"
[[ -n "${REPO_ROOT}" ]] || REPO_ROOT="$(CDPATH='' cd -P -- "${SCRIPT_PATH}/.." && pwd)"
readonly REPO_ROOT

# ---------------------------------------------------------------------------
# Canonical log-line helpers — three levels, three glyphs, three streams.
# log_warn / log_skip are shipped for copy-paste; this minimal template only
# calls log_info, so SC2329 (unused function) is suppressed deliberately.
# ---------------------------------------------------------------------------
log_info() { printf "Info: %s %s\n" "${NDAAL_MARK_OK}" "${*}"; }
# shellcheck disable=SC2317,SC2329  # canonical helper, retained for downstream use
log_warn() { printf "Warning: %s %s\n" "${NDAAL_MARK_WARN}" "${*}" >&2; }
# shellcheck disable=SC2317,SC2329  # canonical helper, retained for downstream use
log_skip() { printf "Skip: %s %s\n" "${NDAAL_MARK_SKIP}" "${*}"; }

# ---------------------------------------------------------------------------
# Canonical dependency-presence helper.
# ---------------------------------------------------------------------------
check_command() {
	if ! command -v "${1}" &> /dev/null; then
		printf "Error: %s %s is not installed or not in PATH. Please install it and try again.\n" \
			"${NDAAL_MARK_FAIL}" "${1}" >&2
		return 1
	fi
	# Success case
	return 0
}

# ---------------------------------------------------------------------------
# fake-osv-scanner.sh specifics
# ---------------------------------------------------------------------------
main() {
	check_command jq
	if [[ -z "${FAKE_IDS:-}" ]]; then
		log_warn "${SCRIPT_NAME}: FAKE_IDS is empty, reporting no advisories"
	fi
	local -a paths=()
	while (($# > 0)); do
		if [[ "${1}" == -L ]]; then
			paths+=("${2}")
			shift
		fi
		shift
	done
	printf '%s\n' "${paths[@]}" | jq -R . | jq -s --arg ids "${FAKE_IDS:-}" --arg pkg "${FAKE_PKG:-lodash@4.17.20}" \
		'{results: map({source: {path: ., type: "sbom"},
     packages: [{package: {name: ($pkg | sub("@[^@]*$"; "")), version: ($pkg | sub("^.*@"; ""))},
                 vulnerabilities: ($ids | split(" ") | map({id: .}))}]})}'
	# osv-scanner exits 1 when it found vulnerabilities, so the stand-in does too.
	exit 1
}

print_script_info() {
	# Belt-and-braces: localise the ERR trap + errexit so this
	# informational footer cannot trip the inherited ndaal_on_error
	# trap.  The footer REUSES the top-captured SCRIPT_PATH / SCRIPT_NAME
	# (see the assignments below) rather than re-deriving them with an
	# inner `cd -P -- && pwd` command-substitution — that earlier form
	# broke once the script had `cd`-ed elsewhere, because a relative
	# BASH_SOURCE no longer resolves, and under the strict mode this
	# template installs (`set -o errtrace` + `shopt -s inherit_errexit`)
	# the inner subshell's non-zero return would (a) echo a misleading
	# `Error: …: command failed` line via the inherited trap, and (b)
	# abort the helper before the final printf.  Real failures still
	# surface via the EXIT trap and the script's explicit `exit` calls.
	trap - ERR
	set +o errexit

	# Reuse the ABSOLUTE SCRIPT_PATH / SCRIPT_NAME captured at the top of the
	# script (before any `cd` during the run).  Re-deriving from a relative
	# ${BASH_SOURCE[0]} here would `cd` into a path that no longer resolves
	# from the changed cwd and leak a spurious `cd: …` error to stderr.
	local script_name="${SCRIPT_NAME}"
	local script_path="${SCRIPT_PATH}"
	local script_path_with_name="${SCRIPT_PATH_WITH_NAME}"

	printf "Info: %s script_name: %s\n" "${NDAAL_MARK_OK}" "${script_name}" >&2
	printf "Info: %s script_path: %s\n" "${NDAAL_MARK_OK}" "${script_path}" >&2
	printf "Info: %s script_path_with_name: %s\n" "${NDAAL_MARK_OK}" "${script_path_with_name}" >&2
	printf "Info: %s Script finished\n" "${NDAAL_MARK_OK}" >&2
}

main "${@}"

print_script_info

exit 0
