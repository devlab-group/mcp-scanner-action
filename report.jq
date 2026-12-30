# The JSON report of mcp-scanner as a job summary, as annotations, or as four lines of counts.
# Names and texts in the report come from the scanned project, so they are escaped before they are Markdown.

def rank: {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}[(. // "") | ascii_upcase] // 0;
def clip($n): gsub("\\s+"; " ") | if length > $n then .[:$n - 1] + "…" else . end;
def md: gsub("\\s+"; " ") | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;") | gsub("(?<c>[\\\\`*_{}\\[\\]()#+!|~@$])"; "\\" + .c) | gsub("://"; "&#58;//") | gsub("(?<w>[Ww][Ww][Ww])\\."; .w + "&#46;");
# jq 1.6 leaves some characters as they are, which end or change a Markdown link
def link: split("/") | map(@uri | gsub("\\("; "%28") | gsub("\\)"; "%29") | gsub("\\*"; "%2A") | gsub("!"; "%21") | gsub("'"; "%27")) | join("/");
def word: gsub("[^A-Za-z_]"; "");
def command: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
def property: command | gsub(":"; "%3A") | gsub(","; "%2C");
def plural($one; $many): "\(.) " + (if . == 1 then $one else $many end);

def place:
  if (.file // "") == "" then "" else
    ((if $inRepo then $prefix else "" end) + .file | clip(120) | md) as $file | (if (.line // 0) > 0 then ":\(.line)" else "" end) as $line
    | if $inRepo then "[\($file)\($line)](\($blob)\($prefix + .file | link)\(if (.line // 0) > 0 then "#L\(.line)" else "" end))" else "\($file)\($line)" end
  end;
# the tool is what the author knows the place by; some titles name it already
def named: (.title // .rule_id // "") as $t | (.tool // "") as $tool | if $tool == "" or ($t | contains($tool)) then $t else "\($t), tool \($tool | clip(60))" end;
def row: "| \(.severity | ascii_downcase) | \(named | clip(220) | md) | \(place) | `\(.rule_id // "" | gsub("[^A-Za-z0-9._-]"; ""))` | `\(.id // "" | gsub("[^A-Za-z0-9_]"; ""))` |";
def table: if length == 0 then empty else "| Severity | Finding | Where | Check | Id |", "|---|---|---|---|---|", (.[:20][] | row), (if length > 20 then "", "\(length - 20) more in the full report." else empty end) end;

([.findings[]? | select(.suppressed | not)] | sort_by(-(.severity | rank), .file // "", .line // 0)) as $all
| ([.findings[]? | select(.suppressed)] | length) as $accepted
| [$all[] | select($failOn != "none" and (.severity | rank) >= ($failOn | rank))] as $blocking
| [$all[] | select(.triage == "needs_review")] as $review
| [$all[] | select(.triage == "context")] as $context
| [$all[] | select(.triage != "needs_review" and .triage != "context")] as $main
# not one file read or question answered; a scan that only missed a part, such as the vulnerability database, is not that
| (($all | length) == 0 and (if .target.kind == "remote" then .status == "ERROR" else (.status // "ERROR") != "COMPLETED" and (.coverage.files_parsed // 0) == 0 end)) as $nothing
# every analyzer repeats the same gap under its own name
| ([.verdict_reasons[]? | sub("^[a-z_]+: "; "") | sub("^a scanner limit stopped the analysis early: "; "")] | reduce .[] as $r ([]; if index([$r]) then . else . + [$r] end)) as $gaps
| if $mode == "counts" then (.status // "ERROR" | word), (.verdict // "UNKNOWN" | word), ($all | length), ($blocking | length), $nothing
  elif $mode == "annotations" then
    # GitHub shows ten of a kind for one step
    $blocking[:10][]
    | "::error title=\("MCP Scanner: \(.severity | ascii_downcase)" | property)" + (if $inRepo and (.file // "") != "" then ",file=\($prefix + .file | property)" + (if (.line // 0) > 0 then ",line=\(.line)" else "" end) else "" end)
      + "::\(named | clip(300) | command)"
  else
    "## MCP Scanner: " + (if ($all | length) == 0 then (if $nothing then "nothing was checked" elif .status == "COMPLETED" then "no findings" else "no findings, but the scan is incomplete" end) else ($main | length | plural("finding"; "findings")) + (if ($review | length) > 0 then ", \($review | length) to review" else "" end) end),
    "",
    "Scanned: \((if .target.kind == "remote" then .target.url // $shown else $shown end) | clip(200) | md). Verdict: **\(.verdict // "UNKNOWN" | md)**. mcp-scanner \(.scanner_version // "" | md).",
    (if (.status // "") != "COMPLETED" then
      "", "> **The scan is incomplete (\(.status // "ERROR" | md)).** Something was not read or could not be followed, so what has no finding is not proven safe.",
      (if ($gaps | length) > 0 then
        "", "<details><summary>What was not checked</summary>", "", ($gaps[:30][] | "- " + (clip(300) | md)), (if ($gaps | length) > 30 then "- and \(($gaps | length) - 30) more in the full report" else empty end), "", "</details>" else empty end) else empty end),
    (if ($main | length) > 0 then "", ($main | table) else empty end),
    (if ($review | length) > 0 then "", "### To review", "", "The impact would be high, but the code alone does not show whether the problem is real.", "", ($review | table) else empty end),
    (if ($context | length) > 0 then "", "<details><summary>\($context | length | plural("note"; "notes")) of low severity or out of reach of a tool's input</summary>", "", ($context | table), "", "</details>" else empty end),
    (if $accepted > 0 then "", ($accepted | plural("accepted finding is"; "accepted findings are")) + " not listed." else empty end),
    "", "<sub>[DevLab MCP Scanner](https://github.com/devlab-group/mcp-scanner)</sub>", ""
  end
