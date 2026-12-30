#!/usr/bin/env bash
# Downloads mcp-scanner, scans a folder or a running server, and writes the job summary and the outputs.
# Works with the bash 3.2 of macOS and the Git Bash of Windows. Everything that comes out of the scanned
# project is untrusted: it never reaches a command line, a workflow command or raw Markdown.
set -euo pipefail

VERSION=v1.4.1
RELEASES=https://github.com/devlab-group/mcp-scanner/releases/download
# the folder of this script: github.action_path names a path outside the container when the job runs in one
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
summary=${GITHUB_STEP_SUMMARY:-/dev/null}

# text for a workflow command: a line break in it would start a new command
escape() { local t=${1//'%'/'%25'}; t=${t//$'\r'/'%0D'}; t=${t//$'\n'/'%0A'}; printf '%s' "$t"; }
die() { printf '::error title=MCP Scanner::%s\n' "$(escape "$1")"; exit 1; }
# one line each: a folder name with a line break must not become a second output
output() { printf '%s=%s\n' "$1" "${2//[$'\r\n']/ }" >> "$GITHUB_OUTPUT"; }
# Git Bash rewrites arguments that look like paths. jq gets them as they are, and its own file as Windows writes it.
native() { if [ -n "$1" ] && command -v cygpath >/dev/null; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
q() { MSYS2_ARG_CONV_EXCL='*' jq "$@"; }
yes_no() { case "$2" in true | false) ;; *) die "$1 must be true or false, not \"$2\"." ;; esac; }

yes_no fail-on-incomplete "$IN_FAIL_ON_INCOMPLETE"
yes_no allow-private-networks "$IN_ALLOW_PRIVATE_NETWORKS"
case "$IN_UPLOAD_SARIF" in auto | true | false) ;; *) die "upload-sarif must be auto, true or false, not \"$IN_UPLOAD_SARIF\"." ;; esac
case "$IN_FAIL_ON" in none | low | medium | high | critical) ;; *) die "fail-on must be none, low, medium, high or critical, not \"$IN_FAIL_ON\"." ;; esac
for tool in curl jq awk; do
  command -v $tool >/dev/null || die "$tool is not installed on this runner or in the container of the job. GitHub's own runners have it."
done

temp=${RUNNER_TEMP:-/tmp}
if command -v cygpath >/dev/null; then temp=$(cygpath -u "$temp"); fi
work=$(mktemp -d "$temp/mcp-scanner.XXXXXX")

# ---- the scanner: the released binary, checked against the checksum in this repository
case "$RUNNER_OS" in Linux) os=linux ;; macOS) os=darwin ;; Windows) os=windows ;; *) die "There is no mcp-scanner build for $RUNNER_OS." ;; esac
case "$RUNNER_ARCH" in X64) arch=amd64 ;; ARM64) arch=arm64 ;; *) die "There is no mcp-scanner build for $RUNNER_ARCH." ;; esac
if [ "$os" = windows ]; then arch=amd64; ext=.exe; else ext=; fi
name=mcp-scanner_${os}_$arch$ext
scanner=$work/$name
curl --fail --silent --show-error --location --proto '=https' --retry 3 --connect-timeout 30 --max-time 300 --output "$scanner" "$RELEASES/$VERSION/$name" || die "Could not download $name $VERSION from GitHub."
want=$(awk -v n="$name" '$2 == n { print $1 }' "$here/checksums.txt")
if command -v sha256sum >/dev/null; then got=$(sha256sum < "$scanner"); else got=$(shasum -a 256 < "$scanner"); fi
[ -n "$want" ] && [ "${got%% *}" = "$want" ] || die "The checksum of $name $VERSION is wrong. The file was not started."
chmod +x "$scanner"

# ---- what to scan
args=(--fail-on "$IN_FAIL_ON")
[ -z "$IN_CONFIG" ] || args+=(--config "$IN_CONFIG")
[ -z "$IN_BASELINE" ] || args+=(--baseline "$IN_BASELINE")
[ -z "$IN_ANALYZERS" ] || args+=(--analyzers "$IN_ANALYZERS")
prefix=
in_repo=false
if [ -n "$IN_URL" ]; then
  case "$IN_URL" in http://* | https://*) ;; *) die "url must start with http:// or https://." ;; esac
  [ "$IN_ALLOW_PRIVATE_NETWORKS" = false ] || args+=(--allow-private-networks)
  target=(remote "$IN_URL")
  shown=$IN_URL
else
  [ -d "$IN_PATH" ] || die "There is no folder \"$IN_PATH\". Is actions/checkout in the job, before this step?"
  # The report names files from the scanned folder on, GitHub from the top of the repository on. The top is the nearest
  # folder with a .git folder: checkout may have put the repository below the workspace. In a submodule .git is a file.
  root=$(cd -- "$IN_PATH" && pwd -P)
  workspace=$(cd -- "$GITHUB_WORKSPACE" && pwd -P)
  case "$root/" in
    "$workspace"/*)
      in_repo=true
      top=$root
      while [ "$top" != "$workspace" ] && [ ! -d "$top/.git" ]; do top=$(dirname -- "$top"); done
      prefix=${root#"$top"}; prefix=${prefix#/}; [ -z "$prefix" ] || prefix=$prefix/
      ;;
  esac
  case "$IN_PATH" in -*) IN_PATH=./$IN_PATH ;; esac
  target=(source "$IN_PATH")
  shown=${prefix:-the whole repository}
  shown=${shown%/}
  $in_repo || shown=$IN_PATH
fi

# ---- the scan. The scanner writes one format per run, so a folder is read twice, at the same time.
json=$work/results.json
sarif=
code=0
if $in_repo; then
  "$scanner" "${target[@]}" "${args[@]}" --format sarif --output "$work/raw.sarif" > "$work/sarif.log" 2>&1 &
  second=$!
fi
"$scanner" "${target[@]}" "${args[@]}" --format json --output "$json" > "$work/scan.log" 2>&1 || code=$?
if $in_repo; then wait "$second" || true; fi

# its messages may quote the project: a line that looks like a workflow command must stay text
stop=mcp-scanner-$RANDOM$RANDOM$RANDOM
printf '::stop-commands::%s\n' "$stop"
cat "$work/scan.log"
printf '\n::%s::\n' "$stop"
case "$code" in
  0 | 2 | 3) ;;
  1) die "mcp-scanner did not accept its settings. The log above says why." ;;
  *) die "mcp-scanner stopped with code $code. Please report it: https://github.com/devlab-group/mcp-scanner/issues" ;;
esac
[ -s "$json" ] || die "mcp-scanner wrote no report."

# ---- the report
report() {
  q -r --arg mode "$1" --arg failOn "$IN_FAIL_ON" --arg prefix "$prefix" --arg shown "$shown" --argjson inRepo "$in_repo" \
    --arg blob "${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-}/blob/${GITHUB_SHA:-}/" \
    -f "$(native "$here/report.jq")" < "$json" | tr -d '\r'
}
report summary >> "$summary"
report annotations
{ read -r status; read -r verdict; read -r findings; read -r blocking; read -r nothing; } < <(report counts)

if $in_repo && [ -s "$work/raw.sarif" ]; then
  # paths from the top of the repository; GitHub refuses a file with a result that names no place
  sarif=$work/results.sarif
  # a report that cannot be read must not fail a job that has its findings in the summary
  q --arg prefix "$prefix" --slurpfile report "$(native "$json")" -f "$(native "$here/sarif.jq")" < "$work/raw.sarif" > "$sarif" || sarif=
fi

if $in_repo && [ -z "$sarif" ]; then
  echo "::warning title=MCP Scanner::The report for the Security tab could not be written. The job summary has the findings."
fi

echo "$findings finding(s), $blocking at or above \"$IN_FAIL_ON\". Status $status, verdict $verdict."
output status "$status"
output verdict "$verdict"
output findings "$findings"
output blocking "$blocking"
output json-file "$(native "$json")"
output sarif-file "$(native "$sarif")"
output top "$(native "${top:-}")"
# two scans in one job need two categories, or the second replaces the first in the Security tab
output category "mcp-scanner$(printf '%s' "${prefix:+/${prefix%/}}" | tr -c 'A-Za-z0-9/._-' '-')"
if [ "$blocking" -gt 0 ]; then
  output fail "$blocking finding(s) at or above \"$IN_FAIL_ON\". The job summary lists them."
elif [ "$nothing" = true ]; then
  # a check that checked nothing must not look like a passed one
  if [ -n "$IN_URL" ]; then
    output fail "The server was not checked: the scanner could not talk to it. A server on localhost needs allow-private-networks: true."
  else
    output fail "Nothing was checked: there is no code in \"$shown\" that the scanner can read. Is path the folder of the MCP server?"
  fi
elif [ "$IN_FAIL_ON_INCOMPLETE" = true ] && [ "$status" != COMPLETED ]; then
  output fail "The scan is incomplete ($status). The job summary says what was not checked."
fi
