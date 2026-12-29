#!/usr/bin/env bash
# Checks docs/examples/scan-and-rerank.yml, the workflow that docs/rerank.md explains. It needs
# yq (mikefarah, v4) and jq, and runs from the repository root. The steps' scripts are run for real,
# with a fake gh in place of the GitHub API.
set -euo pipefail

example=docs/examples/scan-and-rerank.yml
work=$(mktemp -d)
fail() { echo "::error::$1"; exit 1; }

# 0. The page shows the file, not a copy that has drifted.
# shellcheck disable=SC2016  # the backticks belong to the pattern
sed -n '/^```yaml$/,/^```$/p' docs/rerank.md | sed '1d;$d' | head -n "$(wc -l < "$example")" > "$work/shown.yml"
cmp -s "$work/shown.yml" "$example" || fail "the workflow shown in docs/rerank.md is not docs/examples/scan-and-rerank.yml"

# 1. The cron line that the job compares with must be one of the lines under on.schedule. A
#    typo there would send every scheduled run down the re-rank path, and nothing would ever
#    scan again.
used=$(yq '.jobs.rank.env.RERANK' "$example" | sed -n "s/.*github.event.schedule != '\\([^']*\\)'.*/\\1/p")
[[ -n "$used" ]] || fail "no cron line found in the RERANK condition"
grep -Fxq -- "$used" <(yq '.on.schedule[].cron' "$example") \
  || fail "the cron line '$used' in the RERANK condition is not one of the lines under on.schedule"
# The daily line would pass the check above and turn the two paths around.
[[ "$used" =~ \ [0-7]$ ]] || fail "the cron line '$used' in the RERANK condition is not a weekly one"
echo "the weekly cron line '$used' is one of the schedule lines"

# 2. Only runs on main may upload. A pull request runs on refs/pull/N/merge, so a condition on
#    github.ref == 'refs/heads/main' keeps it from replacing the report the next run compares with.
uploads=$(yq '[.jobs.rank.steps[] | select((.uses // "") | test("^actions/upload-artifact@"))] | length' "$example")
(( uploads == 2 )) || fail "expected two upload steps, found $uploads"
without=$(yq '[.jobs.rank.steps[] | select((.uses // "") | test("^actions/upload-artifact@")) | select((.if // "") | contains("github.ref == '"'"'refs/heads/main'"'"'") | not)] | length' "$example")
(( without == 0 )) || fail "an upload step does not require github.ref == 'refs/heads/main'"
echo "both upload steps run on refs/heads/main only"

step() { yq ".jobs.rank.steps[] | select(.id == \"$1\") | .run" "$example"; }
step folders > "$work/folders.sh"
step stored > "$work/stored.sh"
step scan > "$work/scan.sh"
for script in folders stored scan; do [[ -s "$work/$script.sh" ]] || fail "no $script step"; done

# The folders that the scanner and fix-first write to must be made before the scanner runs.
order=$(yq '.jobs.rank.steps[] | (.id // .name // .uses)' "$example" | grep -nE '^(folders|Scan|actions/checkout@.*)$' | cut -d: -f2 | cut -d@ -f1 | paste -sd ' ')
[[ "$order" == "actions/checkout folders Scan" ]] || fail "expected checkout, folders, Scan in this order, got: $order"
[[ "$(yq '.jobs.rank.steps[] | select(.id == "folders") | has("if")' "$example")" == false ]] || fail "the folders step must always run"
mkdir -p "$work/made/ws" "$work/made/tmp"
( cd "$work/made/ws" && RUNNER_TEMP="$work/made/tmp" bash "$work/folders.sh" )
scan_out=$(yq '.jobs.rank.steps[] | select(.name == "Scan") | .with.output' "$example")
report_out=$(yq '.jobs.rank.steps[] | select(.id == "rank") | .with.output' "$example")
# shellcheck disable=SC2016  # the expression is text here
report_out=${report_out/'${{ runner.temp }}'/$work/made/tmp}
[[ -d "$work/made/ws/$(dirname "$scan_out")" ]] || fail "nothing makes the folder of $scan_out"
[[ -d "$(dirname "$report_out")" ]] || fail "nothing makes the folder of $report_out"
echo "the output folders are made before the scan"

# The fake gh: what it answers comes from variables; every call goes to a log. The runs are
# "id:event" words, and --event and --jq do what they do in the real one.
mkdir -p "$work/bin"
cat > "$work/bin/gh" <<'FAKE'
#!/usr/bin/env bash
echo "gh $*" >> "$GH_LOG"
case "$1 $2" in
  "run list")
    [[ "${GH_FAIL:-}" == list ]] && { echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1; }
    event="" filter=""
    while (( $# )); do
      case "$1" in --event) event="$2"; shift ;; --jq) filter="$2"; shift ;; esac
      shift
    done
    for run in ${GH_RUNS:-}; do
      [[ -z "$event" || "${run#*:}" == "$event" ]] && echo "${run%%:*}"
    done | jq -n '[inputs | {databaseId: ., conclusion: "failure"}]' | jq -r "$filter" ;;
  "run download")
    name="" dir=""
    while (( $# )); do
      case "$1" in --name) name="$2"; shift ;; --dir) dir="$2"; shift ;; esac
      shift
    done
    mkdir -p "$dir"
    if [[ "$name" == fix-first-baseline ]]; then echo '{}' > "$dir/fix-first-baseline.json"; fi
    if [[ "$name" == fix-first-scan ]]; then
      echo "$GH_SCANNED" > "$dir/scanned-at.txt"; echo "$GH_COMMIT" > "$dir/commit.txt"; echo '{}' > "$dir/trivy.sarif"
    fi ;;
  api*)
    [[ "${GH_FAIL:-}" == api ]] && { echo "gh: HTTP 500" >&2; exit 1; }
    names="${GH_ARTIFACTS-fix-first-scan fix-first-baseline}"
    # GH_PARTIAL is a run that saved only its report.
    [[ -n "${GH_PARTIAL:-}" && "$2" == */"$GH_PARTIAL"/* ]] && names="fix-first-baseline"
    jq -n --arg names "$names" --argjson expired "${GH_EXPIRED:-false}" \
      '{artifacts: [$names | splits(" +") | select(. != "") | {name: ., expired: $expired}]}' | jq -r "$4" ;;
  *) echo "fake gh: unexpected call: $*" >&2; exit 2 ;;
esac
FAKE
chmod +x "$work/bin/gh"

# Runs the lookup step in a fresh directory. Returns its exit code; its outputs are in $out.
lookup() {
  rm -rf "$work/ws" "$work/tmp"; mkdir -p "$work/ws" "$work/tmp"
  : > "$work/log"; : > "$work/out"
  ( cd "$work/ws" && PATH="$work/bin:$PATH" GH_LOG="$work/log" GITHUB_OUTPUT="$work/out" \
      GITHUB_REPOSITORY=owner/repo RUNNER_TEMP="$work/tmp" GH_TOKEN=x bash "$work/stored.sh" ) > "$work/stdout" 2>&1
}
status=0

# 3a. An empty list is a first run: no comparison, and the job goes on (not on the re-rank path).
status=0; RERANK=false GH_RUNS="" lookup || status=$?
(( status == 0 )) || fail "an empty run list failed the job on the scan path"
grep -qx 'found=false' "$work/out" || fail "an empty run list did not give found=false"
! grep -q 'run download' "$work/log" || fail "something was downloaded without an earlier run"

# 3b. On the re-rank path there is nothing to rank again, which is an error with a clear message.
status=0; RERANK=true GH_RUNS="" lookup || status=$?
(( status != 0 )) || fail "the re-rank path went on without a stored scan"
grep -q 'no stored scan' "$work/stdout" || fail "no clear message without a stored scan"

# 3c. A failing gh call fails the job, in the list and in the artifact lookup, and never reads
#     as a first run.
for what in list api; do
  status=0; RERANK=false GH_RUNS="101:schedule 100:push" GH_FAIL=$what lookup || status=$?
  (( status != 0 )) || fail "a failing 'gh $what' did not fail the job"
  ! grep -qx 'found=false' "$work/out" || fail "a failing 'gh $what' looked like a first run"
done

# 3d. A run that saved no report (its artifact list is empty or expired) is skipped; with none
#     saved anywhere it is a first run.
status=0; RERANK=false GH_RUNS="101:schedule 100:push" GH_ARTIFACTS="" lookup || status=$?
(( status == 0 )) || fail "runs without a report failed the scan path"
grep -qx 'found=false' "$work/out" || fail "runs without a report did not give found=false"
grep -q '::warning::' "$work/stdout" || fail "no warning when no earlier run has a report"
status=0; RERANK=false GH_RUNS="101:schedule 100:push" GH_EXPIRED=true lookup || status=$?
grep -qx 'found=false' "$work/out" || fail "expired artifacts were used"

# 3e. With a report the baseline is downloaded; the re-rank path also gets the scan.
status=0; RERANK=false GH_RUNS="101:schedule 100:push" lookup || status=$?
(( status == 0 )) || fail "the lookup failed with an earlier run"
grep -qx 'found=true' "$work/out" || fail "no found=true with an earlier run"
grep -q 'run download 101 .*--name fix-first-baseline' "$work/log" || fail "the baseline of run 101 was not downloaded"
! grep -q 'name fix-first-scan' "$work/log" || fail "the scan was downloaded on the scan path"
status=0; RERANK=true GH_SCANNED=2026-01-01 GH_RUNS="101:push" lookup || status=$?
(( status == 0 )) || fail "the lookup failed on the re-rank path"
grep -q 'run download 101 .*--name fix-first-scan' "$work/log" || fail "the scan of run 101 was not downloaded"

# 3f. A run that saved only one of the two artifacts is skipped.
status=0; RERANK=true GH_SCANNED=2026-01-01 GH_RUNS="101:schedule 100:push" GH_PARTIAL=101 lookup || status=$?
(( status == 0 )) || fail "a run without a stored scan failed the re-rank path"
grep -q 'run download 100 .*--name fix-first-scan' "$work/log" || fail "the run before the incomplete one was not used"

# 3g. A pull request run is never used: a fork's main branch has the same name, and its workflow
#     can upload anything. The newest of the other runs is used, whatever its event.
status=0; RERANK=true GH_SCANNED=2026-01-01 GH_RUNS="105:pull_request 99:workflow_dispatch 103:push 102:schedule" lookup || status=$?
(( status == 0 )) || fail "the lookup failed with a pull request run in the list"
! grep -q 'run download 105' "$work/log" || fail "the report of a pull request run was downloaded"
grep -q 'run download 103 ' "$work/log" || fail "the newest run that is no pull request was not used"
echo "the lookup skips the comparison only without a saved report, and fails on gh errors"

# 4. The age of the stored scan, and the commit it is of.
sha=0123456789abcdef0123456789abcdef01234567
age() {   # age DATE: runs the freshness step on the re-rank path with a scan from DATE
  rm -rf "$work/ws"; mkdir -p "$work/ws/scan"; echo "$1" > "$work/ws/scan/scanned-at.txt"
  echo "${2-$sha}" > "$work/ws/scan/commit.txt"
  : > "$work/out"
  ( cd "$work/ws" && RERANK=true MAX_SCAN_AGE_DAYS=10 GITHUB_SHA=ffff GITHUB_OUTPUT="$work/out" bash "$work/scan.sh" ) > "$work/stdout" 2>&1
}
status=0; age "$(date -u -d '30 days ago' +%Y-%m-%d)" || status=$?
(( status != 0 )) || fail "a scan 30 days old was accepted"
grep -q 'days ago' "$work/stdout" || fail "no message about the age of the scan"
status=0; age "$(date -u -d '3 days ago' +%Y-%m-%d)" || status=$?
(( status == 0 )) || fail "a scan 3 days old was refused"
grep -qx "date=$(date -u -d '3 days ago' +%Y-%m-%d)" "$work/out" || fail "the scan date is not an output"
grep -qx "commit=$sha" "$work/out" || fail "the scanned commit is not an output"
status=0; age "$(date -u +%Y-%m-%d)" "not a commit" || status=$?
(( status != 0 )) || fail "a commit that is no commit was accepted"
status=0; age "not a date" || status=$?
(( status != 0 )) || fail "a scan date that is no date was accepted"
# On the scan path the date is today's, written next to the scan.
rm -rf "$work/ws"; mkdir -p "$work/ws/scan"; : > "$work/out"
( cd "$work/ws" && RERANK=false MAX_SCAN_AGE_DAYS=10 GITHUB_SHA=$sha GITHUB_OUTPUT="$work/out" bash "$work/scan.sh" ) > /dev/null
[[ "$(cat "$work/ws/scan/scanned-at.txt")" == "$(date -u +%Y-%m-%d)" ]] || fail "the scan path did not write today's date"
[[ "$(cat "$work/ws/scan/commit.txt")" == "$sha" ]] || fail "the scan path did not write the commit"
echo "a stored scan older than the limit fails the job"
echo "The example workflow passes its checks."
