# DevLab MCP Scanner for GitHub Actions

Checks the source code of your MCP server on every pull request with
[DevLab MCP Scanner](https://github.com/devlab-group/mcp-scanner): command and argument injection, path traversal and
SSRF that a tool's input can reach, servers open to the network or to web pages, hidden instructions in tool
descriptions, and vulnerable dependencies. Go, Python, JavaScript, TypeScript, Java and Rust.

The scanner reads the code. It does not install, build or start it.

## Use

Save this as `.github/workflows/mcp-scanner.yml`:

```yaml
name: MCP Scanner
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 5 * * 1" # new vulnerabilities in dependencies

permissions:
  contents: read
  security-events: write # the Security tab
  actions: read # needed for that in a private repository

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: devlab-group/mcp-scanner-action@v1
```

The findings appear in the job summary, in the Security tab of a public repository and next to the changed lines of a
pull request. The job stays green until you choose what should fail it. GitHub adds a check of its own to pull requests, "Code scanning
results", and that one fails on a new finding of high severity. Its threshold is in the repository's settings, under
"Advanced Security".

Put the step before the ones that install or build: generated code in `dist` is read like your own. A repository that
uses a merge queue also needs `merge_group:` under `on`.

## Fail the job on a finding

```yaml
      - uses: devlab-group/mcp-scanner-action@v1
        with:
          fail-on: high
```

`low`, `medium`, `high` and `critical` name the lowest severity that fails the job.

To accept a finding, put its id from the job summary and a reason into a file and name the file in `baseline`:

```yaml
# .github/mcp-scanner-baseline.yaml
f_1a2b3c4d5e6f7089: "the command is fixed, only its argument changes"
```

The id belongs to the place in the code. When lines above the finding are added or removed, or `path` changes, it gets a
new id and has to be accepted again. The baseline and the `config` file decide what fails the job, so review changes to
them like changes to a workflow.

## What "incomplete" means

The scanner says what it could not read or follow, for example a tool registered under a name computed at run time.
Such a scan is `PARTIAL`, and the summary lists the gaps. This is common in larger projects and does not fail the job.
Set `fail-on-incomplete: true` if your project has no gaps and should stay that way.

A scan that could check nothing at all always fails: `path` names the wrong folder, or the code is in a language that the
scanner does not read. In a tree of more than 20,000 files a part is not read, and the summary says so: name the
folder of the server in `path`.

## A server in a folder of a larger repository

```yaml
        with:
          path: packages/my-mcp-server
```

## A running server

Checks authentication, the protocol and the tool descriptions of a live server. None of its tools is called.

```yaml
      - run: node dist/server.js --port 3000 &
      - run: sleep 5
      - uses: devlab-group/mcp-scanner-action@v1
        with:
          url: http://localhost:3000/mcp
          allow-private-networks: true
```

## Inputs

| Input | Default | |
|---|---|---|
| `path` | `.` | Folder with the source code |
| `url` | | A running server to scan instead of the source code |
| `fail-on` | `none` | Lowest severity that fails the job |
| `fail-on-incomplete` | `false` | Fail the job when something could not be checked |
| `baseline` | | File with accepted findings |
| `config` | | [Configuration file](https://github.com/devlab-group/mcp-scanner/blob/master/docs/cli.md#mcp-scanner-config) of mcp-scanner |
| `analyzers` | all that apply | Comma-separated list of [analyzers](https://github.com/devlab-group/mcp-scanner/blob/master/docs/analyzers/README.md) |
| `allow-private-networks` | `false` | Allow a `url` on localhost or in a private network |
| `upload-sarif` | `auto` | Show the findings in the Security tab. `auto` does it in a public repository. A private one needs GitHub Code Security and `true` |

Paths start at the top of the workspace. `defaults.run` of the workflow does not change them.

## Outputs

| Output | |
|---|---|
| `status` | `COMPLETED`, `PARTIAL`, `ERROR` or `SKIPPED` |
| `verdict` | `SAFE`, `UNSAFE` or `UNKNOWN` |
| `findings` | Number of findings, without the accepted ones |
| `blocking` | Number of findings at or above `fail-on` |
| `json-file`, `sarif-file` | Paths of the full reports |

## Security and privacy

- The scanner is the released binary of mcp-scanner v1.4.1. Its checksum is in this repository, and a file with another
  checksum is not started.
- Use the `pull_request` event, not `pull_request_target`. A pull request from a fork needs no secret to be scanned.
- For the strictest setup pin the action to a commit: `devlab-group/mcp-scanner-action@<commit> # v1.0.0`.
- Names and versions of your dependencies go to [OSV.dev](https://osv.dev) to look up known vulnerabilities. Nothing
  is sent to DevLab, and there is no telemetry.

Linux, macOS and Windows runners work, on x64 and ARM. A self-hosted runner or the container of a job needs `bash`,
`curl`, `jq` and `awk`, and access to github.com for the download. The scanner does not use a proxy: where OSV.dev cannot
be reached directly, the scan is incomplete and the rest of it still counts. GitHub Enterprise Server is not tested.

## Show it in your README

```markdown
[![MCP Scanner](https://github.com/OWNER/REPO/actions/workflows/mcp-scanner.yml/badge.svg)](https://github.com/devlab-group/mcp-scanner)
```

## Development

`bash test/run.sh` runs the tests. For a new version of the scanner change `VERSION` in `scan.sh`, copy the lines of the
binaries from its `SHA256SUMS` into `checksums.txt`, and change the version in this file.

Report a vulnerability privately, as [SECURITY.md](https://github.com/devlab-group/mcp-scanner/blob/master/SECURITY.md)
describes. Apache License 2.0.
