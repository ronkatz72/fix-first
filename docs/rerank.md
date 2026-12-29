# Ranking again on a schedule

KEV and EPSS change faster than your code. A repository that nobody pushes to keeps the
ranking of its last scan, even if a CVE in it was added to CISA KEV yesterday. This page shows
one workflow that fixes that: scan once a week, and on the other days rank the stored scanner
output again, with today's KEV and EPSS data and without running a scanner. The workflow
needs fix-first 0.10.0 or later; the `changed` output needs the release that follows it.

A re-rank reads the same findings as the scan, so it can only mark a finding `raised`,
`lowered` or `unchanged` (see [comparing with a baseline](baseline.md)). A `new` or `disclosed`
finding comes from the weekly scan, which finds new code and new advisories.

## How it works

- One workflow, `scan.yml`, with two cron lines. GitHub puts the line that fired in
  `github.event.schedule`, and the job compares it with the weekly one. Pushes, pull requests
  and manual runs scan.
- Both paths save two artifacts: `fix-first-scan` (the scanner SARIF files and the date they
  ran) and `fix-first-baseline` (the JSON report). A re-rank saves the same scan again, so the
  next run finds it.
- Each run compares with the report of the last earlier run on `main` that saved one, so a
  change is reported once. It finds that run with `gh run list`, the way
  [baseline.md](baseline.md#in-github-actions) does, and the job needs `actions: read`.
- Only runs on `refs/heads/main` save artifacts. A pull request is compared with the report and
  never replaces it.
- The alert is a failed run: the Rank step uses `--fail-on-raised critical`, and a CVE that
  joined KEV counts as critical. Exit code 5 means the report was written, so the workflow
  saves it first and fails afterwards in a step named `Alert, a finding is new or more
  urgent`. A failed step with another name is a real failure. The run's summary page says what
  changed.
- The scan has an age limit. A re-rank of a scan older than `MAX_SCAN_AGE_DAYS` (10) fails, so
  a weekly scan that stopped is noticed, and the 90 days that GitHub keeps artifacts are never
  reached unseen. The date the scanners ran is stored in `scan/scanned-at.txt` and passed as
  `run-date`, so the report says when its scan was made.
- An empty `gh run list` means a first run: the run is ranked and not compared. A permission
  or API error fails the job instead, because it must never look like a first run. A re-rank
  with nothing stored fails with a message that says to run the workflow once on `main`.

## The workflow

Save it as `.github/workflows/scan.yml`. The file name matters: the job looks for earlier runs
of `scan.yml`. Replace `<commit SHA>` with the full commit SHA of the version you use, and the
Trivy step with your own scanner.

```yaml
# One workflow that scans once a week and re-ranks the stored scan every other day.
# Save it as .github/workflows/scan.yml: the lookup of the earlier run below names that file.
# Replace <commit SHA> with the full commit SHA of the release you use, and the scanner step
# with your own scanner. Explained in docs/rerank.md.
name: Scan and re-rank

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:
  schedule:
    - cron: "17 3 * * 1"      # Mondays: run the scanners, then rank
    - cron: "17 3 * * 0,2-6"  # the other days: rank the stored scan, run no scanner

# actions: read lets the job find and download the artifacts of an earlier run.
permissions:
  contents: read
  actions: read

jobs:
  rank:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    env:
      # true on the daily schedule only. The cron line here must be the weekly one above, word
      # for word; GitHub puts the line that fired into github.event.schedule.
      RERANK: ${{ github.event_name == 'schedule' && github.event.schedule != '17 3 * * 1' }}
      # A stored scan older than this many days fails the job instead of being ranked again.
      MAX_SCAN_AGE_DAYS: "10"
    steps:
      # --- Full scan: pushes, pull requests, the weekly run and a manual run -------------------
      - uses: actions/checkout@<commit SHA>
        if: env.RERANK != 'true'
        with:
          persist-credentials: false

      - name: Scan
        if: env.RERANK != 'true'
        uses: aquasecurity/trivy-action@<commit SHA>
        with:
          scan-type: fs
          format: sarif
          output: scan/trivy.sarif

      # --- Re-rank: the earlier run's scan and report ---------------------------------------
      - name: Get the report of the last run on main, and with RERANK its scan
        id: stored
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          dir="$RUNNER_TEMP/stored"
          mkdir -p "$dir"
          # No "|| true" and no 2>/dev/null anywhere here: a permission error or an API error
          # stops the job. Only an empty list means that there is no earlier run.
          candidates=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow scan.yml --branch main \
            --status completed --limit 10 --json databaseId,conclusion \
            --jq '.[] | select(.conclusion == "success" or .conclusion == "failure") | .databaseId')
          run_id=""
          for id in $candidates; do
            # A run that failed to alert (exit code 5) still saved its report; one that failed
            # before the upload did not, and the next one is tried.
            count=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$id/artifacts" \
              --jq '[.artifacts[] | select(.name == "fix-first-baseline" and (.expired | not))] | length')
            if [[ "$count" != 0 ]]; then run_id="$id"; break; fi
          done
          if [[ -z "$run_id" ]]; then
            if [[ "$RERANK" == true ]]; then
              echo "::error::there is no stored scan to rank again. Run this workflow once on main (Actions, Run workflow) first."
              exit 1
            fi
            echo "::notice::no earlier run on main has saved a report: this run is ranked, not compared"
            echo "found=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          gh run download "$run_id" --repo "$GITHUB_REPOSITORY" --name fix-first-baseline --dir "$dir/baseline"
          if [[ "$RERANK" == true ]]; then
            gh run download "$run_id" --repo "$GITHUB_REPOSITORY" --name fix-first-scan --dir scan
          fi
          echo "found=true" >> "$GITHUB_OUTPUT"

      # The date the scanners ran, kept next to their output. A daily run copies it on, so the
      # age of the scan is not the age of the run that ranked it again.
      - name: Check how old the scan is
        id: scan
        run: |
          set -euo pipefail
          mkdir -p scan
          if [[ "$RERANK" == true ]]; then
            scanned=$(tr -d '[:space:]' < scan/scanned-at.txt)
            [[ "$scanned" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "::error::scan/scanned-at.txt does not hold a date"; exit 1; }
            age=$(( ( $(date -u +%s) - $(date -u -d "$scanned" +%s) ) / 86400 ))
            if (( age > MAX_SCAN_AGE_DAYS )); then
              echo "::error::the stored scan is from $scanned, $age days ago (the limit is $MAX_SCAN_AGE_DAYS). The weekly scan has not run or has failed."
              exit 1
            fi
          else
            scanned=$(date -u +%Y-%m-%d)
            echo "$scanned" > scan/scanned-at.txt
          fi
          echo "date=$scanned" >> "$GITHUB_OUTPUT"

      - name: Rank
        id: rank
        # The step fails with exit code 5 when something was raised. That is the alert, but the
        # report is still wanted: it is saved below, and the alert comes after it.
        continue-on-error: true
        uses: ronkatz72/fix-first@<commit SHA> # v0.10.0
        with:
          sarif: scan/*.sarif
          format: json
          output: ${{ runner.temp }}/report/fix-first-baseline.json
          run-date: ${{ steps.scan.outputs.date }}
          args: ${{ steps.stored.outputs.found == 'true' && format('--include-suppressed --baseline {0}/stored/baseline/fix-first-baseline.json --fail-on-new high --fail-on-raised critical', runner.temp) || '--include-suppressed' }}

      # Only runs on main save anything, so a pull request never replaces the report that the
      # next run compares with.
      - name: Save the scan
        if: ${{ !cancelled() && github.ref == 'refs/heads/main' && steps.rank.outputs.report != '' }}
        uses: actions/upload-artifact@<commit SHA>
        with:
          name: fix-first-scan
          path: scan/

      - name: Save the report
        if: ${{ !cancelled() && github.ref == 'refs/heads/main' && steps.rank.outputs.report != '' }}
        uses: actions/upload-artifact@<commit SHA>
        with:
          name: fix-first-baseline
          path: ${{ runner.temp }}/report/fix-first-baseline.json

      # Exit code 5 from the Rank step is told apart from a real failure by the report output,
      # which is set only when fix-first wrote its report.
      - name: Alert, a finding is new or more urgent
        if: ${{ !cancelled() && steps.rank.outcome == 'failure' && steps.rank.outputs.report != '' }}
        run: |
          echo "::error::fix-first found a new or more urgent finding (exit code 5). The run's summary page lists it, and the report is saved."
          exit 5

      - name: Ranking failed
        if: ${{ !cancelled() && steps.rank.outcome == 'failure' && steps.rank.outputs.report == '' }}
        run: |
          echo "::error::the Rank step failed before it wrote a report; see its log"
          exit 1
```

Change the cron lines to your own times, and change the line in `RERANK` to match the weekly
one. A CI check in this repository fails if the line in `RERANK` is not one of the lines under
`on.schedule`: with a typo there, every scheduled run would re-rank and nothing would scan.

## The `changed` output

The action has an output `changed`. With `--baseline` in `args` it is `true` if any finding is
`new`, `disclosed` or `raised`, and `false` if none is. Without a baseline it is empty, because
nothing was compared. A finding that was `lowered` or `fixed` does not count. Use it for steps
that do not need the report itself, for example to open an issue only when something changed:

```yaml
- if: ${{ steps.rank.outputs.changed == 'true' }}
  run: echo "something is new or more urgent"
```

The value comes from the report: `summary.baseline.changed`, which fix-first itself writes to
its JSON and SARIF reports ([JSON format](json-format.md)). The action reads it from the report
file. For the `text` and `markdown` formats, or when the report goes to the log, it ranks once
more in JSON format, offline with the data of the first run, and reads that. Reading needs `jq`,
which GitHub-hosted runners have; without it the action writes a warning and leaves the output
empty. A jar from before the value existed (the `version` input) is read from the counts.

## Limits

- The daily run uses the scan of the last weekly run, so a finding that was fixed since then
  is still ranked until the next scan.
- The notification is a failed run, which GitHub reports to the people who watch the
  repository's workflows. It is not an issue or a message.
- Artifacts are kept 90 days by default. The age limit above fails long before that.
