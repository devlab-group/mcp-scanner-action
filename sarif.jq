# The scanner's SARIF as GitHub code scanning reads it. GitHub takes the severity and the title of an alert from the
# rule, not from the result, so every severity of a check is a rule of its own, and the rule texts name the check and
# not the first finding. $report is the JSON report of the same folder: it has the title of each finding.
def severity: {"9.5": "critical", "7.5": "high", "5.0": "medium", "3.0": "low"}[.properties["security-severity"] // ""] // "info";
def words: gsub("_"; " ") | (.[:1] | ascii_upcase) + .[1:];
($report[0].findings // [] | map({key: (.id // ""), value: (.title // "")}) | from_entries) as $title
| .runs[] |= (
    (.tool.driver.rules // [] | map({key: .id, value: (.properties.tags // [])}) | from_entries) as $tags
    | ((.results // [])
        # GitHub refuses a result that names no place, and does not read "suppressions": an accepted finding is left out
        | map(select(((.locations // []) | length > 0) and ((.suppressions // []) | length == 0))
          | .properties.check = .ruleId
          | .ruleId = "\(.ruleId)/\(severity)"
          | del(.ruleIndex)
          | .message.text = ([$title[.partialFingerprints.mcpScannerFindingId // ""], .message.text] | map(select(. != null and . != "")) | join(". "))
          | .locations[].physicalLocation.artifactLocation.uri |= ($prefix + . | split("/") | map(@uri) | join("/"))
          # a finding without a line, such as a vulnerable dependency in a lock file, would otherwise share one alert with its neighbours
          | if (.locations[0].physicalLocation.region.startLine // 0) > 0 then . else .partialFingerprints.primaryLocationLineHash = (.partialFingerprints.mcpScannerFindingId // "") end)) as $results
    | .results = $results
    | .tool.driver.rules = ($results | map({id: .ruleId, check: .properties.check, score: (.properties["security-severity"] // "0.0")}) | unique_by(.id) | map(
        (($tags[.check] // [])[0] // .check) as $category
        | {id, name: .check, shortDescription: {text: "\($category | words) (\(.check))"},
           fullDescription: {text: "A finding of the mcp-scanner check \(.check). The message of each alert says what was found."},
           help: {text: "https://github.com/devlab-group/mcp-scanner/blob/master/docs/analyzers/README.md"},
           properties: ({tags: (["security"] + ($tags[.check] // []))} + (if .score == "0.0" then {} else {"security-severity": .score} end))})))
