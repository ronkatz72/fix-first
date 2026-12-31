# Comparing with a baseline

`--baseline FILE` compares this run with the JSON report of an earlier one, for example the
report of the commit a pull request branches from. It needs 0.5.0 or later.
Where the baseline comes from is up to you: for example a report that the job on main keeps
as a build artifact, which the job on the pull request downloads before it runs.

```bash
# on main
java -jar fix-first.jar --include-suppressed --format json --output baseline.json *.sarif
# on the branch
java -jar fix-first.jar --baseline baseline.json *.sarif
```

## In GitHub Actions

The workflow of the [demo repository](https://github.com/ronkatz72/fix-first-vulnerable-demo/blob/main/.github/workflows/scan.yml)
does this with the Action. Main writes the baseline as JSON and keeps it as an artifact:

```yaml
- name: Write the baseline
  if: github.ref == 'refs/heads/main'
  uses: ronkatz72/fix-first@<commit SHA> # v0.11.0
  with:
    format: json
    output: ${{ runner.temp }}/fix-first-baseline.json
    args: --include-suppressed
    summary: "false"
    sarif: scanner.sarif
- uses: actions/upload-artifact@<commit SHA>
  if: github.ref == 'refs/heads/main'
  with:
    name: fix-first-baseline
    path: ${{ runner.temp }}/fix-first-baseline.json
```

A pull request downloads the latest one from main (the job needs `actions: read`) and runs
the Action with `--baseline` and a failure option:

```yaml
- name: Get the baseline from main
  id: baseline
  if: github.event_name == 'pull_request'
  env:
    GH_TOKEN: ${{ github.token }}
  run: |
    run_id=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow scan.yml --branch main \
      --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')
    if [[ -n "$run_id" ]] && gh run download "$run_id" --repo "$GITHUB_REPOSITORY" \
        --name fix-first-baseline --dir "$RUNNER_TEMP/baseline"; then
      echo "args=--baseline $RUNNER_TEMP/baseline/fix-first-baseline.json --fail-on-new high" >> "$GITHUB_OUTPUT"
    else
      echo "args=" >> "$GITHUB_OUTPUT"   # no baseline yet: ranked, not compared
    fi
- uses: ronkatz72/fix-first@<commit SHA> # v0.11.0
  with:
    args: ${{ steps.baseline.outputs.args }}
    sarif: scanner.sarif
- uses: github/codeql-action/upload-sarif@<commit SHA>
  if: ${{ !cancelled() }}
  with:
    sarif_file: fix-first.sarif
```

To compare a stored scan with fresh KEV and EPSS data every day, see
[ranking again on a schedule](rerank.md).

The report is written before the step fails, and `if: ${{ !cancelled() }}` lets the upload
run after it, so the alerts that explain the failure reach code scanning. The latest run of
main is not always the commit a pull request branched from: a finding that main fixed in
between shows as `new` on a pull request that still has it.

The summary gets one line, for example
`Compared with a baseline of 68 findings: 3 new, 1 disclosed, 2 raised, 1 lowered, 61 unchanged, 4 fixed`,
and each finding is marked with its state (`fixed` ones are only counted, as they are gone):

| State | A dependency | Any other finding |
|---|---|---|
| `new` | This package name, version and manifest were not in the baseline. | Its `fixFirst/v2` fingerprint was not in the baseline. |
| `disclosed` | The package was there, and this advisory (CVE, or rule id without one) is new. | Not used. |
| `raised` | The same advisory, and the priority is higher than in the baseline, or the CVE is in CISA KEV now and was not. | The same, for the fingerprint. |
| `lowered` | The same advisory, and the priority is lower (EPSS fell, the scanner lowered the severity), or the CVE left CISA KEV. | The same, for the fingerprint. |
| `unchanged` | The package and the advisory were there, at the same priority. | The fingerprint was there, at the same priority. |
| `fixed` (counted) | No finding of this package and manifest has any advisory that the baseline finding had. | The fingerprint is gone. |

- The ranking does not change. The exit code changes only with `--fail-on-new` or
  `--fail-on-raised`.
- `raised` is about the priority fix-first computed, so a CVE that entered KEV is `raised`
  even when the level stays `critical`. When one package finding has several matching
  findings in the baseline, the most urgent of them is the one compared with.
- A finding that the scanner suppresses now is hidden, not fixed. A suppressed finding in the
  baseline is not counted as fixed when it goes away, since it was never ranked.
- A dependency finding that lost one of its CVEs, but not all, is not `fixed`.
- A scanner that reports nothing at all counts all its findings as `fixed`, and no gate
  fails on that: its file may be missing, empty or unreadable, and the report looks the same
  as when everything was fixed. fix-first warns on standard error when a scanner of the
  baseline has no finding in this run: `the baseline has 63 findings from Trivy and this run
  has none`. The exit code is not affected.
- Line numbers do not count, so adding lines above a finding does not make it new.
- Manifest paths are compared as written, apart from `\` and a leading `./` or `/`. A scanner
  that starts reporting paths from another root makes its dependencies look new. So can a
  different set of scanners, which may change the tool that a merged finding is shown from.
- Make the baseline with `--include-suppressed`. Otherwise a finding that was suppressed then
  and is not now counts as `new`.
- A baseline that is missing, unreadable, not a JSON report with format `fix-first/1`, or
  made by an older fix-first stops the run with exit code 3. Those reports lack fields that
  the comparison needs (`package`, the `fixFirst/v2` fingerprint, `priority`, `kev`), so make
  a new baseline from the same commit.
