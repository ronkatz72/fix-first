# GitHub Action

In a workflow, after the scanners have written their SARIF files:

```yaml
- uses: ronkatz72/fix-first@<commit SHA> # v0.11.0
  with:
    sarif: |
      semgrep.sarif
      trivy.sarif
      gitleaks.sarif
- uses: github/codeql-action/upload-sarif@<commit SHA>
  with:
    sarif_file: fix-first.sarif
    category: fix-first
```

The upload step needs `security-events: write`. The ranked findings then appear as code
scanning alerts, with fix-first's priority as their severity
([what GitHub shows](sarif.md#sarif)). Pin the action to a full commit SHA, as for any action: a tag
can be moved.

The action downloads the release jar, runs `gh attestation verify` on it and stops if the
jar was not built by this repository's release workflow from `main`. Then it downloads
today's KEV and EPSS data and runs the jar. It needs Java 21, which GitHub-hosted runners
have, and runs on Linux, Windows and macOS runners, all three tested in CI.

| Input | Default | |
|---|---|---|
| `sarif` | (required) | Files or glob patterns, one per line. Spaces inside a line are part of the path. Use `/` between folders, also on Windows. `**` (any depth) needs bash 4, so it works on Linux and Windows runners but not on macOS, which ships bash 3.2; there, list the files or use single-level wildcards. A pattern that matches nothing is an error. |
| `format` | `sarif` | `text`, `json`, `markdown` or `sarif`. |
| `output` | `fix-first.sarif` | Report file. Empty prints the report to the job log. |
| `args` | | Other options, separated by spaces, for example `--epss-threshold 0.2`. Values cannot contain spaces. |
| `version` | the action's release | Release to download. A jar older than 0.9.0, which added `--run-id`, `--run-date` and `--commit-sha`, does not know them: with such a `version` or `jar`, set `run-id` and `commit-sha` to empty strings. |
| `jar` | | A jar to run instead, for example one your organization built and approved. Not attested. |
| `run-id` | the workflow run's id and attempt, such as `51984313310-1` | Recorded in the report as the run that made it (`--run-id`). An empty string leaves it out. |
| `run-date` | | When the scan ran (`--run-date`), a date or a UTC time. There is no default, because fix-first does not read the clock: pass it from an earlier step if you want it recorded, for example `run-date: ${{ steps.when.outputs.day }}` after a step that writes `day=$(date -u +%F)` to `$GITHUB_OUTPUT`. |
| `commit-sha` | the commit of the workflow run | Recorded in the report as the commit that was scanned (`--commit-sha`). In a `pull_request` run `github.sha` is the temporary merge commit GitHub builds, not the last commit of the branch; pass `${{ github.event.pull_request.head.sha }}` to record that one. An empty string leaves it out. |
| `summary` | `true` | Show the start of the report on the workflow run's page, as the [Markdown report](output-formats.md#markdown): its summary, the first 10 packages as a table and the first 20 findings. The packages come before the findings, as the report lists them with `--by-package=10`; an `args` with `--by-package` is replaced for the page. A report that is longer is cut between findings, below 60,000 characters, and a last line says how many findings are not shown. This needs no code scanning, so it also works in private repositories without a code scanning license. Every value from a scanner is in a code span, so it cannot add links or images to the page. `false` turns it off. |
| `comment` | `false` | Also post the same text as one comment on the pull request. The comment is updated on every run, never added again. See [Comment on the pull request](#comment-on-the-pull-request). |

The command line gives the same report for the same input and options. The action does not by
default: `run-id` and `commit-sha` are different on every workflow run, so two runs over the same
SARIF files differ in the `run` part of the report. Set both to empty strings for a report that
depends only on the findings and on the KEV and EPSS data.

The output `report` is the report's path. The output `changed` is `true` if, compared with the
`--baseline` in `args`, any finding is `new`, `disclosed` or `raised`, `false` if none is, and
empty without a baseline ([more](rerank.md#the-changed-output)). Every input reaches the action's scripts through
environment variables, never through the script text, so input values cannot run commands.

## Comment on the pull request

With `comment: true` the action posts the start of the report, the same text as the run's page, as
a comment on the pull request. It writes one comment and updates it on every run, so a pull request
with ten pushes still has one comment. A hidden first line marks it; the action only updates a
comment that starts with that line and was written by a bot account.

```yaml
permissions:
  contents: read
  pull-requests: write

steps:
  - uses: ronkatz72/fix-first@<commit SHA>
    with:
      sarif: |
        semgrep.sarif
        trivy.sarif
      comment: "true"
```

- **The workflow needs `pull-requests: write`.** The action uses the `token` input for it, which
  is the workflow's own token unless you pass another.
- **A pull request from a fork gets a read-only token** with the `pull_request` event, so there
  the comment is skipped and the run's page still shows the report. With `pull_request_target`
  the token can write; think about that before you use the event, as for any workflow that
  handles a fork's code. In that job, do not check out or run the fork's code: the action only
  needs the SARIF files, and a job with a write token must not execute what a stranger sent.
- **A comment that cannot be written is a warning, not a failure.** The report is what the
  action is for; a missing permission must not turn a build red.
- Outside a pull request (a push, a schedule) `comment: true` does nothing.
- The text is cut between findings below 60,000 characters, under the 65,536 that GitHub allows
  in a comment, and ends with a line that says how many findings are not shown. Every value from a
  scanner is in a code span, so a finding cannot add a link, an image or an `@name` to the comment.

## Failing a build

By default fix-first only ranks: it exits 0 whatever it finds. With `--fail-on`,
the step fails when a finding is at a priority level or above. The upload step then needs
`if: ${{ !cancelled() }}`, otherwise GitHub skips it after the failure and the alerts that
explain it never reach code scanning:

```yaml
- uses: ronkatz72/fix-first@<commit SHA>
  with:
    sarif: |
      semgrep.sarif
      trivy.sarif
    args: --fail-on critical
- uses: github/codeql-action/upload-sarif@<commit SHA>
  if: ${{ !cancelled() }}
  with:
    sarif_file: fix-first.sarif
    category: fix-first
```

The job log shows why, for example `failing: 2 findings at critical (--fail-on critical)`. Under
that line it names the findings that fail the build, up to ten, with the number they have in the
report (`  2. CRITICAL CVE-2022-42889, pom.xml:1`), so that a finding that an exception accepts is not
among them and the one that still fails can be found.
`--fail-on` counts every finding, including ones that were there before the change being
built, except findings accepted by an [exception](exceptions.md) (`args: --exceptions
exceptions.json`, which needs `run-date`). To fail only on what the change did, compare with a baseline
([how](baseline.md#comparing-with-a-baseline)) and use:

- `--fail-on-new LEVEL`: a `new` finding at `LEVEL` or above fails the build.
- `--fail-on-raised LEVEL`: a `disclosed` or `raised` finding at `LEVEL` or above fails the
  build. `lowered` and `fixed` never do.

They combine with each other and with `--fail-on`, for example
`--baseline baseline.json --fail-on-new high --fail-on-raised high`. Each reason goes to
standard error on its own line, for example
`failing: 1 new finding at high or above (--fail-on-new high)`. A suppressed finding never
counts. The upload step needs `if: ${{ !cancelled() }}` here as well.
