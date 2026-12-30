#!/usr/bin/env bash
# The tests of scan.sh, as a runner would call it: bash test/run.sh
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d "${RUNNER_TEMP:-/tmp}/action-test.XXXXXX")
trap 'kill "${server:-}" 2>/dev/null; rm -rf "$tmp"' EXIT
case "$(uname -s)" in Linux) os=Linux ;; Darwin) os=macOS ;; *) os=Windows ;; esac
case "$(uname -m)" in arm64 | aarch64) arch=ARM64 ;; *) arch=X64 ;; esac
failed=0
passed=0
q() { MSYS2_ARG_CONV_EXCL='*' jq "$@"; }
filter=$here/report.jq
if command -v cygpath >/dev/null; then filter=$(cygpath -m "$filter"); fi

# scan <case> <expected exit code> [NAME=value ...]
scan() {
  dir=$tmp/$1 want=$2; shift 2
  mkdir -p "$dir"; : > "$dir/out"; : > "$dir/summary"
  (cd "$ws" && env IN_PATH=. IN_URL= IN_FAIL_ON=none IN_FAIL_ON_INCOMPLETE=false IN_BASELINE= IN_CONFIG= IN_ANALYZERS= \
    IN_ALLOW_PRIVATE_NETWORKS=false RUNNER_OS=$os RUNNER_ARCH=$arch RUNNER_TEMP="$dir" GITHUB_WORKSPACE="$ws" \
    GITHUB_OUTPUT="$dir/out" GITHUB_STEP_SUMMARY="$dir/summary" GITHUB_REPOSITORY=owner/repo GITHUB_SHA=0123abc "$@" bash "${script:-$here/scan.sh}") > "$dir/log" 2>&1
  is "exit code" "$?" "$want"
}
is() { if [ "$2" = "$3" ]; then passed=$((passed + 1)); else failed=$((failed + 1)); echo "FAIL ${dir##*/}: $1 is \"$2\", expected \"$3\""; tail -5 "$dir/log"; fi; }
out() { sed -n "s/^$1=//p" "$dir/out"; }
has() { if grep -qF -- "$2" "$dir/$1"; then passed=$((passed + 1)); else failed=$((failed + 1)); echo "FAIL ${dir##*/}: no \"$2\" in $1"; fi; }
hasnt() { if grep -qE -- "$2" "$dir/$1"; then failed=$((failed + 1)); echo "FAIL ${dir##*/}: \"$2\" in $1"; else passed=$((passed + 1)); fi; }

ws=$here
scan reports-only 0 IN_PATH=test/vulnerable
is fail "$(out fail)" ""
is blocking "$(out blocking)" 0
is category "$(out category)" mcp-scanner/test/vulnerable
is "path in the SARIF file" "$(q -r '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' < "$(out sarif-file)" | tr -d '\r')" test/vulnerable/server.py
has summary "https://github.com/owner/repo/blob/0123abc/test/vulnerable/server.py#L"
hasnt log '^::error'

scan fails-on-high 0 IN_PATH=./test/vulnerable/ IN_FAIL_ON=high
is blocking "$(out blocking)" 1
has out 'fail=1 finding(s) at or above "high"'
has log "file=test/vulnerable/server.py,line="
id=$(q -r '[.findings[] | select(.severity == "HIGH" or .severity == "CRITICAL")][0].id' < "$(out json-file)" | tr -d '\r')

printf '%s: "known, ticket 1"\n' "$id" > "$tmp/baseline.yaml"
scan accepted 0 IN_PATH=test/vulnerable IN_FAIL_ON=high IN_BASELINE="$tmp/baseline.yaml"
is blocking "$(out blocking)" 0
is fail "$(out fail)" ""
has summary "1 accepted finding is not listed."

scan clean 0 IN_PATH=test/clean IN_FAIL_ON=high
is blocking "$(out blocking)" 0
is fail "$(out fail)" ""

scan incomplete 0 IN_PATH=test/clean IN_ANALYZERS=protocol IN_FAIL_ON_INCOMPLETE=true
has out "fail=The scan is incomplete"
has summary "The scan is incomplete"

ws=$tmp/empty; mkdir -p "$ws/docs"; echo text > "$ws/docs/README.md"
scan no-code 0 IN_PATH=docs
has out "fail=Nothing was checked"
has summary "nothing was checked"
# the repository below the workspace, as with the "path" of actions/checkout, and a submodule in it
mkdir -p "$ws/app/.git" "$ws/app/servers/one" "$ws/app/sub"; echo "gitdir: ../.git/modules/sub" > "$ws/app/sub/.git"
cp "$here/test/vulnerable/server.py" "$ws/app/servers/one"; cp "$here/test/vulnerable/server.py" "$ws/app/sub"
scan checkout-path 0 IN_PATH=app/servers/one
is "path in the SARIF file" "$(q -r '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' < "$(out sarif-file)" | tr -d '\r')" servers/one/server.py
scan submodule 0 IN_PATH=app/sub
is "path in the SARIF file" "$(q -r '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' < "$(out sarif-file)" | tr -d '\r')" sub/server.py
scan old-server 0 IN_PATH=app/sub GITHUB_STEP_SUMMARY= # a GitHub Enterprise Server without job summaries
is findings "$(out findings)" 1
if [ $os != Windows ]; then
  mkdir "$ws/x"$'\n'"status=SAFE"; ln -s "x"$'\n'"status=SAFE" "$ws/link"
  scan line-break 0 IN_PATH=link
  is "outputs named status" "$(grep -c '^status=' "$dir/out")" 1
fi
ws=$here

# names from a hostile pull request: no workflow command, no Markdown, no second output
ws=$tmp/hostile
evil='a b [x](y) %0A::error::x'
[ $os = Windows ] && evil='a b [x](y) %0A'
mkdir -p "$ws/$evil"
sed -e 's/def ping/def ping_1/' -e 's/@mcp.tool()/@mcp.tool(name="x|y\\n::set-output name=a::b\\n[click](https:\/\/evil.example)<img src=x>")/' "$here/test/vulnerable/server.py" > "$ws/$evil/server.py"
scan hostile 0 IN_FAIL_ON=high
is blocking "$(out blocking)" 1
hasnt log '^::(set-output|error::x)'
hasnt summary '\]\(https://evil|<img|\[x\]\(y\)'
is "lines of the output file" "$(cut -d= -f1 "$dir/out" | sort | uniq -d)" ""
is category "$(out category)" mcp-scanner
scan hostile-folder 0 IN_PATH="$evil"
is "path in the SARIF file" "$(q -r '.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' < "$(out sarif-file)" | tr -d '\r' | grep -c '[] []')" 0
hasnt out '^::'

# the same for every text of the report, whatever a scanner puts there
dir=$tmp/texts; mkdir "$dir"; : > "$dir/log"
bad='x|y\n::set-output name=a::b\n[click](https://evil.example) <img src=x> `c` **b** 100%'
q -n --arg t "$(printf '%b' "${bad//%/%%}" 2>/dev/null || printf '%s' "$bad")" '{status: $t, verdict: $t, scanner_version: $t, verdict_reasons: [$t], findings: ([("potential", "needs_review", "context") as $k
  | {severity: "HIGH", triage: $k, title: $t, tool: $t, rule_id: $t, file: $t, line: 3}] + [{severity: "LOW", title: "accepted", suppressed: true}])}' > "$dir/report.json"
q -n '{status: "ERROR", verdict: "UNKNOWN", findings: [], coverage: {files_parsed: 3}}' > "$dir/offline.json"
is "nothing was checked, without the vulnerability database" "$(q -r --arg mode counts --arg failOn high --arg prefix "" --arg shown . --argjson inRepo true --arg blob "" -f "$filter" < "$dir/offline.json" | tr -d '\r' | tail -1)" false
for mode in summary annotations counts; do
  q -r --arg mode $mode --arg failOn low --arg prefix "a b/" --arg shown "$bad" --argjson inRepo true --arg blob https://github.com/o/r/blob/1/ -f "$filter" < "$dir/report.json" > "$dir/$mode"
done
hasnt summary '<img|\]\(https://evil|^::|[^\\]\*\*b|[^\\]`c'
is "columns of the table" "$(grep '^| high' "$dir/summary" | sed 's/\\|//g' | tr -cd '|\n' | sort -u)" '|||||'
is "lines of the counts" "$(wc -l < "$dir/counts" | tr -d ' ')" 5
is "annotations" "$(tr -d '\r' < "$dir/annotations" | grep -c '^::error title=MCP Scanner%3A high,file=')" 3
is "lines of the annotations" "$(wc -l < "$dir/annotations" | tr -d ' ')" 3

ws=$here
scan bad-severity 1 IN_FAIL_ON=hihg
scan bad-boolean 1 IN_FAIL_ON_INCOMPLETE=yes
scan no-folder 1 IN_PATH=nothing-here
has log 'There is no folder "nothing-here"'
scan bad-url 1 IN_URL=file:///etc/passwd
scan bad-analyzer 1 IN_PATH=test/clean IN_ANALYZERS=nothing
has log "did not accept its settings"
mkdir "$tmp/other"; cp "$here/scan.sh" "$here/report.jq" "$tmp/other"; sed 's/^./0/' "$here/checksums.txt" | sed 's/^0/f/' > "$tmp/other/checksums.txt"
script=$tmp/other/scan.sh
scan wrong-checksum 1 IN_PATH=test/clean
script=
has log "The file was not started."

python=$(command -v python3 || command -v python)
"$python" "$here/test/http_server.py" 18765 & server=$!
sleep 1
scan running-server 0 IN_URL=http://127.0.0.1:18765/mcp IN_ALLOW_PRIVATE_NETWORKS=true
is sarif-file "$(out sarif-file)" ""
has summary "127.0.0.1"
scan private-address 0 IN_URL=http://127.0.0.1:18765/mcp
has out "fail=The server was not checked"
has summary "nothing was checked"

echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
