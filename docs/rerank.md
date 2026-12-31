# Ranking again on a schedule

KEV and EPSS change faster than your code. A repository that nobody pushes to keeps the
ranking of its last scan, even if a CVE in it was added to CISA KEV yesterday. This page shows
one workflow that fixes that: scan once a week, and on the other days rank the stored scanner
output again, with today's KEV and EPSS data and without running a scanner. The workflow
needs fix-first 0.10.0 or later; the `changed` output needs 0.11.0 or later.

A re-rank reads the same findings as the scan, so it can only mark a finding `raised`,
`lowered` or `unchanged` (see [comparing with a baseline](baseline.md)). A `new` or `disclosed`
finding comes from the weekly scan, which finds new code and new advisories.

## How it works

- One workflow, `scan.yml`, with two cron lines. GitHub puts the line that fired in
  `github.event.schedule`, and the job compares it with the weekly one. Pushes, pull requests
  and manual runs scan.
- Both paths save two artifacts: `fix-first-scan` (the scanner SARIF files, the date they ran
  and the commit they scanned) and `fix-first-baseline` (the JSON report). A re-rank saves the same scan again, so the
  next run finds it.
- Each run compares with the report of the last earlier run on `main` that saved both, so a
  change is reported once. It finds that run with `gh run list`, and the job needs
  `actions: read`. Runs on the same branch wait for each other (`concurrency`).
- Only runs on `refs/heads/main` save artifacts, and only artifacts of `push`, `schedule` and
  `workflow_dispatch` runs are read. The second rule is the one that protects the report: a pull
  request can change the workflow file, so it can remove the first one.
- The alert is a failed run: the Rank step uses `--fail-on-new high --fail-on-raised high`.
  The second level also covers `disclosed`, and a CVE that joined KEV counts as critical. Exit code 5 means the report was written, so the workflow
  saves it first and fails afterwards in a step named `Alert, a finding is new or more
  urgent`. A failed step with another name is a real failure. The run's summary page says what
  changed.
- The scan has an age limit. A re-rank of a scan older than `MAX_SCAN_AGE_DAYS` (10) fails, so
  weekly scans that fail while the daily runs go on are noticed. It cannot notice that the whole
  workflow stopped (see [Limits](#limits)). The date the scanners ran is stored in `scan/scanned-at.txt` and passed as
  `run-date`, so the report says when its scan was made.
- With no earlier run the run is ranked and not compared. The same happens, with a warning, when
  none of the last 30 runs of each kind saved a report. A permission or API error fails the job instead, because it must never look like a first run. A re-rank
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

# One run at a time for each branch or pull request. A re-rank that starts while a push is still
# being scanned would store the older scan again, and the next run would use that one. queue: max
# lets every run wait its turn; the default cancels a waiting run when another one arrives.
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: false
  queue: max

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

      # Neither Trivy nor fix-first makes the folder of its output file. After the checkout,
      # which empties the workspace.
      - name: Make the output folders
        id: folders
        run: mkdir -p scan "$RUNNER_TEMP/report"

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
          # stops the job.
          # Only these events: --branch goes by the name of the head branch, so it also matches a
          # pull request from the main branch of a fork, and such a pull request can change this
          # file and upload any report it likes.
          candidates=""
          for event in push schedule workflow_dispatch; do
            ids=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow scan.yml --branch main \
              --event "$event" --status completed --limit 30 --json databaseId,conclusion \
              --jq '.[] | select(.conclusion == "success" or .conclusion == "failure") | .databaseId')
            candidates+="$ids"$'\n'
          done
          run_id=""
          for id in $(sort -rnu <<< "$candidates"); do   # the newest run has the highest id
            # A run that failed to alert (exit code 5) still saved its scan and report; one that
            # failed before both uploads did not, and the next one is tried.
            saved=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$id/artifacts" \
              --jq '[.artifacts[] | select(.expired | not) | .name] | contains(["fix-first-scan", "fix-first-baseline"])')
            if [[ "$saved" == true ]]; then run_id="$id"; break; fi
          done
          if [[ -z "$run_id" ]]; then
            if [[ "$RERANK" == true ]]; then
              echo "::error::there is no stored scan to rank again. Run this workflow once on main (Actions, Run workflow) first."
              exit 1
            fi
            if [[ -n "${candidates//[[:space:]]/}" ]]; then
              echo "::warning::there are earlier runs on main, but none of the latest has a saved report: this run is ranked, not compared, and cannot alert"
            else
              echo "::notice::no earlier run on main: this run is ranked, not compared"
            fi
            echo "found=false" >> "$GITHUB_OUTPUT"
            exit 0
          fi
          gh run download "$run_id" --repo "$GITHUB_REPOSITORY" --name fix-first-baseline --dir "$dir/baseline"
          if [[ "$RERANK" == true ]]; then
            gh run download "$run_id" --repo "$GITHUB_REPOSITORY" --name fix-first-scan --dir scan
          fi
          echo "found=true" >> "$GITHUB_OUTPUT"

      # The date the scanners ran and the commit they scanned, kept next to their output. A daily
      # run copies them on, so the report does not name the date or commit of the re-rank.
      - name: Check how old the scan is
        id: scan
        run: |
          set -euo pipefail
          if [[ "$RERANK" == true ]]; then
            scanned=$(tr -d '[:space:]' < scan/scanned-at.txt)
            [[ "$scanned" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "::error::scan/scanned-at.txt does not hold a date"; exit 1; }
            commit=$(tr -d '[:space:]' < scan/commit.txt)
            [[ "$commit" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] || { echo "::error::scan/commit.txt does not hold a commit"; exit 1; }
            age=$(( ( $(date -u +%s) - $(date -u -d "$scanned" +%s) ) / 86400 ))
            if (( age > MAX_SCAN_AGE_DAYS )); then
              echo "::error::the stored scan is from $scanned, $age days ago (the limit is $MAX_SCAN_AGE_DAYS). The weekly scan has not run or has failed."
              exit 1
            fi
          else
            scanned=$(date -u +%Y-%m-%d)
            commit="$GITHUB_SHA"
            echo "$scanned" > scan/scanned-at.txt
            echo "$commit" > scan/commit.txt
          fi
          { echo "date=$scanned"; echo "commit=$commit"; } >> "$GITHUB_OUTPUT"

      - name: Rank
        id: rank
        # The step fails with exit code 5 when something is new or more urgent. That is the alert,
        # but the report is still wanted: it is saved below, and the alert comes after it.
        # --fail-on-raised is also the level for a new advisory in a package that was there.
        continue-on-error: true
        uses: ronkatz72/fix-first@<commit SHA> # v0.11.0
        with:
          sarif: scan/*.sarif
          format: json
          output: ${{ runner.temp }}/report/fix-first-baseline.json
          run-date: ${{ steps.scan.outputs.date }}
          commit-sha: ${{ steps.scan.outputs.commit }}
          args: ${{ steps.stored.outputs.found == 'true' && format('--include-suppressed --baseline {0}/stored/baseline/fix-first-baseline.json --fail-on-new high --fail-on-raised high', runner.temp) || '--include-suppressed' }}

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
nothing was compared. A finding that was `lowered` or `fixed` does not count. There is no
priority level in it, so it can be `true` in a run that does not alert. Use it for steps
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
- `run-date` is the day the scan ran, not the day of the re-rank. With [exceptions](exceptions.md)
  that means an exception that expires between two scans stays in force until the next scan, at
  most for `MAX_SCAN_AGE_DAYS` (10) days.
- In a public repository GitHub disables scheduled workflows after 60 days without repository
  activity. Then nothing runs, the age check included, and nothing fails. For a repository that
  nobody pushes to, check now and then that the workflow is still enabled.
- The notification is a failed run. For a scheduled run GitHub notifies one person: who created
  the workflow, last changed its cron lines or last enabled it again. It is not an issue or a
  message.
- A scan that succeeds with no findings by mistake looks the same as one where everything was
  fixed: it is stored, the log has a warning, and the next good scan reports its findings as
  `new`.
- Artifacts are kept 90 days by default.
