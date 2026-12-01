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
# @file push-sbom.sh
# @brief Loop 1: write one stripped CycloneDX SBOM per module into the store.
# @description
#   Builds one CycloneDX JSON SBOM per module (every `package-lock.json`, plus
#   a root `pom.xml`), strips names and links with `strip.jq`, and commits the
#   result to the store under the app id you choose. It never installs or
#   builds: npm reads the lockfile only, Maven runs only the CycloneDX goal.
#
#   Usage: `push-sbom.sh [OPTIONS] <project-dir> <store-dir>`
#
#   Environment:
#
#   - `SBOM_APP_ID`: required, a readable app name (for example
#     `leave-request`), never the customer's name. One store per customer;
#     random ids only if a store ever holds several customers' apps.
#   - `SBOM_VERSION`: default is the git short sha of the project.
#   - `SBOM_PUSH=1`: `git push` the store after committing.
#
#   Exit status:
#
#   - 0: SBOMs written.
#   - 1: a generator failed, or no `package-lock.json` or `pom.xml` was found.
#   - 2: a `-l`/`--log` path guard tripped.
#   - 64: usage error (unknown option, missing argument, invalid app id).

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

# ===========================================================================
# OPTIONAL CLI overlay (1/3) — early pre-scan.
# ---------------------------------------------------------------------------
# The five canonical options every option-bearing ndaal script MUST offer are
# -h/--help, -V/--version, -v/--verbose, -q/--quiet, -l/--log FILE (see
# skills/bash/SKILL.md → "Standard CLI options").  A script that takes NO flags
# needs no parser — DELETE all three OPTIONAL-CLI-overlay blocks in that case.
#
# This early pre-scan honours -q/-v/-l for the WHOLE run by routing output
# BEFORE the first Info line is emitted.  This template's log helpers print to
# STDOUT, so -q/-l must redirect BOTH streams; a script whose log helpers all
# go to stderr (`>&2`) should redirect stderr ONLY (swap the `>`/`2>` forms).
# -h / -V are fully parsed + validated later in parse_cli_options().
# ---------------------------------------------------------------------------
VERBOSE=0
QUIET=0
LOG_FILE=""
declare -a ndaal_prescan_args=("$@")
for ((ndaal_i = 0; ndaal_i < ${#ndaal_prescan_args[@]}; ndaal_i++)); do
	case "${ndaal_prescan_args[ndaal_i]}" in
		-q | --quiet) QUIET=1 ;;
		-v | --verbose) VERBOSE=1 ;;
		# A `-`-leading value is a mistyped flag, not a path.  Ignoring it
		# HERE is load-bearing: this pre-scan runs BEFORE parse_cli_options,
		# so without the guard `-l -q` created a file literally named `-q`
		# and only then exited 2 from the parser — the validation happened
		# after the side effect it was supposed to prevent.  Leaving
		# LOG_FILE empty lets the parser report the usage error cleanly.
		-l | --log)
			if [[ "${ndaal_prescan_args[ndaal_i + 1]:-}" != -* ]]; then
				LOG_FILE="${ndaal_prescan_args[ndaal_i + 1]:-}"
			fi
			;;
		*) ;;
	esac
done
if [[ -n "${LOG_FILE}" ]]; then
	# Validate BEFORE redirecting.  `tee` runs inside a process substitution,
	# so its failure NEVER reaches this shell's exit status: without these
	# probes an unwritable path produced `tee: …: Permission denied` on the
	# terminal, exit 0, and no log file — an operator who asked for an audit
	# log silently got none.  skills/bash "Standard CLI options" is explicit:
	# `-l` / `--log` with an unwritable path is a log-path guard -> exit 2
	# (the path-guard code; an unknown FLAG is the usage class -> exit 64).
	ndaal_log_dir="$(dirname -- "${LOG_FILE}")"
	if ! mkdir -p -v -- "${ndaal_log_dir}" > /dev/null 2>&1; then
		printf "Error: %s -l/--log: cannot create directory: %s\n" \
			"${NDAAL_MARK_FAIL}" "${ndaal_log_dir}" >&2
		exit 2
	fi
	# REFUSE A SYMLINK.  This check MUST come before the write probe below:
	# `>>` follows a symlink, and for a DANGLING one it creates the target.
	# Measured — an attacker who can write in the log directory (/tmp, a
	# shared spool, any CI scratch dir) pre-creates the log path as a link to
	# a file this user can write, and the script appends its entire output
	# straight through into that file.  Classic CWE-59.
	#
	# Residual risk, stated rather than papered over: this is a check-then-
	# open race.  Closing it needs O_NOFOLLOW, which bash cannot express —
	# see skills/rust-path-security for how the Rust side solves the same
	# problem properly with cap-std.  For a per-run log the atomically safe
	# alternative is `set -C` plus `>` (bash's O_CREAT|O_EXCL), which refuses
	# both a symlink-to-existing-file and a dangling one; it is not used here
	# because an audit log must APPEND, so run 2 cannot destroy run 1.
	if [[ -L "${LOG_FILE}" ]]; then
		printf "Error: %s -l/--log: refusing to write through a symlink: %s\n" \
			"${NDAAL_MARK_FAIL}" "${LOG_FILE}" >&2
		exit 2
	fi

	if [[ -e "${LOG_FILE}" ]]; then
		# Appending to a file you do not own hands your output to its owner.
		# GNU form FIRST: GNU `stat -f` is --file-system, which prints the file
		# system of the log and fails only on the '%u' operand - its output
		# lands in the value and the owner check refused every existing log on
		# Linux (measured on Debian 13, 2026-09-24). BSD `stat -c` fails
		# without printing anything, so this order is right on both.
		ndaal_log_uid="$(stat -c '%u' -- "${LOG_FILE}" 2> /dev/null \
			|| stat -f '%u' -- "${LOG_FILE}" 2> /dev/null || printf "%s" "")"
		if [[ "${ndaal_log_uid}" != "${EUID}" ]]; then
			printf "Error: %s -l/--log: not owned by this user (uid %s): %s\n" \
				"${NDAAL_MARK_FAIL}" "${ndaal_log_uid:-unknown}" "${LOG_FILE}" >&2
			exit 2
		fi
		# `umask 077` only applies at CREATION.  An existing 0666 log keeps
		# 0666, and every line this script prints then lands in a
		# world-readable file.  Tighten it.
		ndaal_log_mode="$(stat -c '%a' -- "${LOG_FILE}" 2> /dev/null \
			|| stat -f '%Lp' -- "${LOG_FILE}" 2> /dev/null || printf "%s" "")"
		# The regex guard is not decoration: an empty or non-numeric value
		# reaching `$(( ))` is an arithmetic-injection sink (skills/bats
		# "Arithmetic-injection overlay").  `8#` because stat prints OCTAL
		# digits, which bash would otherwise read as decimal.
		# NO `--` after chmod: BSD/macOS chmod does not accept an
		# end-of-options marker and treats `--` as a FILENAME, so
		# `chmod -v 0600 -- file` fails with "chmod: --: No such file or
		# directory" and, under errexit, takes the whole script with it.
		# (GNU chmod accepts it; stat, mkdir and dirname accept it on both.)
		# The leading-dash case `--` would have guarded is closed in the
		# option parser instead, which rejects a FILE starting with `-`.
		if [[ "${ndaal_log_mode}" =~ ^[0-7]+$ ]] && ((8#${ndaal_log_mode} & 8#77)); then
			chmod -v 0600 "${LOG_FILE}" >&2
		fi
	fi

	# `:  >>` is the real probe — it creates the file when absent and appends
	# nothing when present, so it answers "can this run actually write here?"
	# rather than guessing from permission bits (which get ACLs, read-only
	# mounts and full filesystems wrong).
	#
	# `2> /dev/null` comes FIRST: redirections are applied left to right, so
	# with the append first bash emits its own "Permission denied" to the
	# real stderr before the silencer is in place, and the operator sees a
	# raw line-number error instead of the actionable message below.
	if ! : 2> /dev/null >> "${LOG_FILE}"; then
		printf "Error: %s -l/--log: file is not writable: %s\n" \
			"${NDAAL_MARK_FAIL}" "${LOG_FILE}" >&2
		exit 2
	fi
	if ((QUIET)); then
		exec > "${LOG_FILE}" 2>&1
	else
		# `|| true`: a tee failure cannot reach this shell anyway (it runs in a
		# process substitution; the write probe above is the real check), and
		# without it shellcheck -o all reports SC2312 under a config that enables it.
		exec > >(tee -a -- "${LOG_FILE}" || true) 2>&1
	fi
elif ((QUIET)); then
	exec > /dev/null 2>&1
fi
# ===========================================================================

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

# OPTIONAL CLI overlay — version string surfaced by -V/--version.  Bump on any
# behaviour change.  Delete with the rest of the overlay if the script is
# flag-less.
VERSION="1.0.0"
readonly VERSION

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
# push-sbom.sh specifics
# ---------------------------------------------------------------------------
readonly CDX_NPM="@cyclonedx/cyclonedx-npm@6.0.1"
readonly CDX_MVN="org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom"
declare -i SBOM_COUNT=0
declare -a POSITIONAL=()

print_usage() {
	cat << USAGE_EOF
Usage: ${SCRIPT_NAME} [OPTIONS] <project-dir> <store-dir>

One CycloneDX JSON SBOM per module, stripped, committed to the store.
Environment: SBOM_APP_ID (required), SBOM_VERSION, SBOM_PUSH=1

OPTIONS:
    -h, --help              Show this help message and exit
    -V, --version           Show version information and exit
    -v, --verbose           Enable verbose mode (detailed debug output)
    -q, --quiet             Suppress all console output (quiet mode)
    -l, --log FILE          Write all output to specified log file
        --no-emoji          Force ASCII status markers ([ok]/[fail]) instead
                            of emoji (same effect as NDAAL_NO_EMOJI=1)
USAGE_EOF
}

parse_cli_options() {
	while (($# > 0)); do
		case "${1}" in
			-h | --help)
				print_usage
				exit 0
				;;
			-V | --version)
				printf "%s %s\n" "${SCRIPT_NAME}" "${VERSION}"
				exit 0
				;;
			-v | --verbose)
				VERBOSE=1
				shift
				;;
			-q | --quiet)
				QUIET=1
				shift
				;;
			-l | --log)
				# `${2:?…}` aborts a non-interactive shell with status 1, but
				# skills/bash "Standard CLI options" treats a broken -l/--log
				# as a log-path guard -> exit 2 (the path-guard code, not the
				# exit-64 unknown-flag usage class), and every script's own
				# shdoc says 2. An explicit check is the only way to honour that.
				if (($# < 2)) || [[ -z "${2}" ]]; then
					printf "Error: %s -l/--log requires a FILE argument\n" \
						"${NDAAL_MARK_FAIL}" >&2
					print_usage >&2
					exit 2
				fi
				# A FILE starting with `-` is a mistyped flag, not a path.
				# Without this, `-l -q` silently creates a file literally
				# named `-q`, and every later command that takes the path
				# without an end-of-options marker misparses it as an option.
				if [[ "${2}" == -* ]]; then
					printf 'Error: %s -l/--log: FILE may not start with "-": %s\n' \
						"${NDAAL_MARK_FAIL}" "${2}" >&2
					print_usage >&2
					exit 2
				fi
				LOG_FILE="${2}"
				shift 2
				;;
			--no-emoji)
				# Accept-and-ignore.  The emoji gate near the top of the file
				# already scanned "$@" for this flag at load time -- it has to,
				# because NDAAL_MARK_OK/FAIL/WARN/SKIP are readonly long before any
				# parser runs.  This arm exists so the flag the gate honours is
				# also a flag the parser ACCEPTS; without it every --no-emoji
				# invocation dies at the `*)` arm with exit 64.
				shift
				;;
			--)
				shift
				POSITIONAL+=("${@}")
				break
				;;
			-*)
				printf "Error: %s unknown option: %s\n" "${NDAAL_MARK_FAIL}" "${1}" >&2
				print_usage >&2
				exit 64
				;;
			*)
				POSITIONAL+=("${1}")
				shift
				;;
		esac
	done
}

# @description Strip one raw SBOM with strip.jq and store it as `<module>.cdx.json`.
#
# @arg $1 string Path of the raw SBOM.
# @arg $2 string Module name (file stem in the store).
#
# @exitcode 0 SBOM stored.
# @exitcode 1 jq failed.
save_sbom() {
	local raw="${1}"
	local module="${2}"
	jq --arg id "${SBOM_ID}" --arg ver "${SBOM_VER}" \
		-f "${SCRIPT_PATH}/strip.jq" "${raw}" > "${SBOM_OUT}/${module}.cdx.json"
	SBOM_COUNT=$((SBOM_COUNT + 1))
	log_info "  ${SBOM_ID}/${module}" >&2
}

# @description Generate and store one SBOM per package-lock.json below a project.
#
# @arg $1 string Absolute project directory.
#
# @exitcode 0 All lockfiles processed.
# @exitcode 1 cyclonedx-npm failed for a lockfile.
sbom_npm_modules() {
	local proj="${1}"
	local lock dir rel name log
	while IFS= read -r -d '' lock; do
		dir="$(dirname -- "${lock}")"
		rel="${dir#"${proj}"}"
		rel="${rel#/}"
		name="npm-$(printf '%s' "${rel:-root}" | tr '/' '-')"
		log="${NDAAL_TMPDIR}/${name}.log"
		# --ignore-npm-errors: lockfile drift (package.json and lock disagree)
		# must not block the SBOM; fix the drift separately.
		if ! (cd -P -- "${dir}" && npm_config_ignore_scripts=true \
			npx --yes "${CDX_NPM}" --package-lock-only --ignore-npm-errors \
			--output-format JSON --output-file "${NDAAL_TMPDIR}/${name}.json" 2> "${log}"); then
			printf 'Error: %s cyclonedx-npm failed in %s:\n' "${NDAAL_MARK_FAIL}" "${rel:-.}" >&2
			tail -n 5 -- "${log}" >&2
			exit 1
		fi
		save_sbom "${NDAAL_TMPDIR}/${name}.json" "${name}"
	done < <(find "${proj}" -name package-lock.json -not -path '*/node_modules/*' \
		-not -path '*/.git/*' -print0 | sort -z)
}

# @description Generate and store the SBOM of a root pom.xml (aggregate build).
#
# @arg $1 string Absolute project directory.
#
# @exitcode 0 Done, or no root pom.xml.
# @exitcode 1 The Maven CycloneDX goal failed.
sbom_maven_root() {
	local proj="${1}"
	# Only a root pom.xml (aggregate build); nested independent Maven projects
	# need their own run.
	if [[ -f "${proj}/pom.xml" ]]; then
		if ! (cd -P -- "${proj}" \
			&& mvn -B -q "${CDX_MVN}" -DskipNotDeployed=false -DoutputFormat=json); then
			printf 'Error: %s Maven SBOM failed\n' "${NDAAL_MARK_FAIL}" >&2
			exit 1
		fi
		save_sbom "${proj}/target/bom.json" maven
	fi
}

# @description Commit (and optionally push) the app folder in the store.
#
# @exitcode 0 Committed, nothing to commit, or the store is not a git repo.
commit_store() {
	if git -C "${SBOM_STORE_DIR}" rev-parse --git-dir > /dev/null 2>&1; then
		git -C "${SBOM_STORE_DIR}" add -A -- "${SBOM_ID}"
		git -C "${SBOM_STORE_DIR}" commit -q -m "sbom: ${SBOM_ID} ${SBOM_VER}" \
			|| log_info "no changes to commit" >&2
		if [[ "${SBOM_PUSH:-0}" == 1 ]]; then
			# Each app writes only its own folder, so a rebase over other
			# apps' pushes never conflicts.
			git -C "${SBOM_STORE_DIR}" pull -q --rebase && git -C "${SBOM_STORE_DIR}" push -q
		fi
	fi
}

main() {
	parse_cli_options "${@}"
	if ((${#POSITIONAL[@]} != 2)); then
		printf 'Error: %s expected <project-dir> <store-dir>\n' "${NDAAL_MARK_FAIL}" >&2
		print_usage >&2
		exit 64
	fi
	if [[ -z "${SBOM_APP_ID:-}" ]]; then
		printf 'Error: %s set SBOM_APP_ID to the app name, e.g. leave-request (never the customer name)\n' "${NDAAL_MARK_FAIL}" >&2
		exit 64
	fi
	if [[ ! "${SBOM_APP_ID}" =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*$ ]]; then
		printf 'Error: %s SBOM_APP_ID: letters, digits and dashes only\n' "${NDAAL_MARK_FAIL}" >&2
		exit 64
	fi
	check_command jq
	check_command npx
	local proj store
	proj="$(CDPATH='' cd -P -- "${POSITIONAL[0]}" && pwd -P)"
	store="$(CDPATH='' cd -P -- "${POSITIONAL[1]}" && pwd -P)"
	SBOM_ID="${SBOM_APP_ID}"
	SBOM_STORE_DIR="${store}"
	SBOM_VER="${SBOM_VERSION:-$(git -C "${proj}" rev-parse --short HEAD 2> /dev/null || printf 'unknown')}"
	SBOM_OUT="${store}/${SBOM_ID}"
	# A module removed from the app disappears too; git keeps the history.
	rm -r -f -- "${SBOM_OUT}"
	mkdir -p -v -- "${SBOM_OUT}" > /dev/null
	if ((VERBOSE)); then
		log_info "project=${proj} store=${store} id=${SBOM_ID} version=${SBOM_VER}"
	fi

	sbom_npm_modules "${proj}"
	sbom_maven_root "${proj}"

	if ((SBOM_COUNT == 0)); then
		printf 'Error: %s no package-lock.json or pom.xml found in %s\n' "${NDAAL_MARK_FAIL}" "${proj}" >&2
		exit 1
	fi
	commit_store
	log_info "${SBOM_COUNT} SBOM(s) for ${SBOM_ID}@${SBOM_VER} in ${SBOM_OUT}" >&2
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
