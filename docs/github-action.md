# GitHub Action

In a workflow, after the scanners have written their SARIF files:

```yaml
- uses: ronkatz72/fix-first@<commit SHA> # v0.7.0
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
| `version` | the action's release | Release to download. |
| `jar` | | A jar to run instead, for example one your organization built and approved. Not attested. |
| `summary` | `true` | Show the start of the report on the workflow run's page, as the [Markdown report](output-formats.md#markdown): its summary, the first 10 packages as a table and the first 20 findings. The packages come before the findings, as the report lists them with `--by-package=10`; an `args` with `--by-package` is replaced for the page. A report that is longer is cut between findings, below 60,000 characters, and a last line says how many findings are not shown. This needs no code scanning, so it also works in private repositories without a code scanning license. Every value from a scanner is in a code span, so it cannot add links or images to the page. `false` turns it off. |

The output `report` is the report's path. Every input reaches the action's scripts through
environment variables, never through the script text, so input values cannot run commands.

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

The job log shows why, for example `failing: 2 findings at critical (--fail-on critical)`.
`--fail-on` counts every finding, including ones that were there before the change being
built. To fail only on what the change did, compare with a baseline
([how](baseline.md#comparing-with-a-baseline)) and use:

- `--fail-on-new LEVEL`: a `new` finding at `LEVEL` or above fails the build.
- `--fail-on-raised LEVEL`: a `disclosed` or `raised` finding at `LEVEL` or above fails the
  build. `lowered` and `fixed` never do.

They combine with each other and with `--fail-on`, for example
`--baseline baseline.json --fail-on-new high --fail-on-raised high`. Each reason goes to
standard error on its own line, for example
`failing: 1 new finding at high or above (--fail-on-new high)`. A suppressed finding never
counts. The upload step needs `if: ${{ !cancelled() }}` here as well.
