#!/usr/bin/env bash
# Checks docs/examples/scan-and-rerank.yml, the workflow that docs/rerank.md explains. It needs
# yq (mikefarah, v4) and runs from the repository root. The steps' scripts are run for real,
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
echo "the weekly cron line '$used' is one of the schedule lines"

# 2. Only runs on main may upload. A pull request runs on refs/pull/N/merge, so a condition on
#    github.ref == 'refs/heads/main' keeps it from replacing the report the next run compares with.
uploads=$(yq '[.jobs.rank.steps[] | select((.uses // "") | test("^actions/upload-artifact@"))] | length' "$example")
(( uploads == 2 )) || fail "expected two upload steps, found $uploads"
without=$(yq '[.jobs.rank.steps[] | select((.uses // "") | test("^actions/upload-artifact@")) | select((.if // "") | contains("github.ref == '"'"'refs/heads/main'"'"'") | not)] | length' "$example")
(( without == 0 )) || fail "an upload step does not require github.ref == 'refs/heads/main'"
echo "both upload steps run on refs/heads/main only"

step() { yq ".jobs.rank.steps[] | select(.id == \"$1\") | .run" "$example"; }
step stored > "$work/stored.sh"
step scan > "$work/scan.sh"
for script in stored scan; do [[ -s "$work/$script.sh" ]] || fail "no $script step"; done

# The fake gh: what it answers comes from variables; every call goes to a log.
mkdir -p "$work/bin"
cat > "$work/bin/gh" <<'FAKE'
#!/usr/bin/env bash
echo "gh $*" >> "$GH_LOG"
case "$1 $2" in
  "run list")
    [[ "${GH_FAIL:-}" == list ]] && { echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1; }
    printf '%s' "${GH_RUNS:-}" ;;
  "run download")
    name="" dir=""
    while (( $# )); do
      case "$1" in --name) name="$2"; shift ;; --dir) dir="$2"; shift ;; esac
      shift
    done
    mkdir -p "$dir"
    if [[ "$name" == fix-first-baseline ]]; then echo '{}' > "$dir/fix-first-baseline.json"; fi
    if [[ "$name" == fix-first-scan ]]; then
      echo "$GH_SCANNED" > "$dir/scanned-at.txt"; echo '{}' > "$dir/trivy.sarif"
    fi ;;
  api*)
    [[ "${GH_FAIL:-}" == api ]] && { echo "gh: HTTP 500" >&2; exit 1; }
    echo "${GH_COUNT:-1}" ;;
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
  status=0; RERANK=false GH_RUNS=$'101\n100\n' GH_FAIL=$what lookup || status=$?
  (( status != 0 )) || fail "a failing 'gh $what' did not fail the job"
  ! grep -qx 'found=false' "$work/out" || fail "a failing 'gh $what' looked like a first run"
done

# 3d. A run that saved no report (its artifact list is empty or expired) is skipped; with none
#     saved anywhere it is a first run.
status=0; RERANK=false GH_RUNS=$'101\n100\n' GH_COUNT=0 lookup || status=$?
(( status == 0 )) || fail "runs without a report failed the scan path"
grep -qx 'found=false' "$work/out" || fail "runs without a report did not give found=false"

# 3e. With a report the baseline is downloaded; the re-rank path also gets the scan.
status=0; RERANK=false GH_RUNS=$'101\n100\n' lookup || status=$?
(( status == 0 )) || fail "the lookup failed with an earlier run"
grep -qx 'found=true' "$work/out" || fail "no found=true with an earlier run"
grep -q 'run download 101 .*--name fix-first-baseline' "$work/log" || fail "the baseline of run 101 was not downloaded"
! grep -q 'fix-first-scan' "$work/log" || fail "the scan was downloaded on the scan path"
status=0; RERANK=true GH_SCANNED=2026-01-01 GH_RUNS=$'101\n' lookup || status=$?
(( status == 0 )) || fail "the lookup failed on the re-rank path"
grep -q 'run download 101 .*--name fix-first-scan' "$work/log" || fail "the scan of run 101 was not downloaded"
echo "the lookup skips the comparison only for an empty list, and fails on gh errors"

# 4. The age of the stored scan.
age() {   # age DATE: runs the freshness step on the re-rank path with a scan from DATE
  rm -rf "$work/ws"; mkdir -p "$work/ws/scan"; echo "$1" > "$work/ws/scan/scanned-at.txt"
  : > "$work/out"
  ( cd "$work/ws" && RERANK=true MAX_SCAN_AGE_DAYS=10 GITHUB_OUTPUT="$work/out" bash "$work/scan.sh" ) > "$work/stdout" 2>&1
}
status=0; age "$(date -u -d '30 days ago' +%Y-%m-%d)" || status=$?
(( status != 0 )) || fail "a scan 30 days old was accepted"
grep -q 'days ago' "$work/stdout" || fail "no message about the age of the scan"
status=0; age "$(date -u -d '3 days ago' +%Y-%m-%d)" || status=$?
(( status == 0 )) || fail "a scan 3 days old was refused"
grep -qx "date=$(date -u -d '3 days ago' +%Y-%m-%d)" "$work/out" || fail "the scan date is not an output"
status=0; age "not a date" || status=$?
(( status != 0 )) || fail "a scan date that is no date was accepted"
# On the scan path the date is today's, written next to the scan.
rm -rf "$work/ws"; mkdir -p "$work/ws"; : > "$work/out"
( cd "$work/ws" && RERANK=false MAX_SCAN_AGE_DAYS=10 GITHUB_OUTPUT="$work/out" bash "$work/scan.sh" ) > /dev/null
[[ "$(cat "$work/ws/scan/scanned-at.txt")" == "$(date -u +%Y-%m-%d)" ]] || fail "the scan path did not write today's date"
echo "a stored scan older than the limit fails the job"
echo "The example workflow passes its checks."
