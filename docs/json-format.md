# JSON

The layout is versioned by the `format` field (`fix-first/1`); within a version, fields are
only added, never renamed or removed.

```text
{
  "format": "fix-first/1",
  "fixFirstVersion": "0.11.0" or null,
  "summary": { "findings", "byPriority": {"critical", "high", ...}, "knownExploited",
               "raised", "duplicatesMerged", "byTool": {"Trivy": 5, ...}, "suppressed",
               "owaspTop10": {"A01:2025", ..., "A10:2025", "none"},
               "exceptions": {"accepted", "expired", "stale", "partial"}   (only with --exceptions) },
  "run":     {"date", "id", "commit"}   (only when --run-date, --run-id or --commit-sha is given)
  "intel":   { "kev": {"version", "cves"} or null,
               "epss": {"scoreDate", "cves", "threshold"} or null },
  "coverage": [ {"tool", "status", "results", "executionSuccessful", "notifications", "artifacts"} ],
  "inputs":  { "sarif": [ {"name", "sha256"} ],
               "kev": {"sha256"} or null, "epss": {"sha256"} or null,
               "exceptions": {"sha256"}   (only with --exceptions) },
  "findings": [ {
      "rank", "priority", "severity", "score", "raised",
      "tool", "ruleId", "message", "location": {"uri", "line"},
      "package": {"name", "version", "manifest"} or null,
      "fingerprints": {"fixFirst/v1", "fixFirst/v2"},
      "cves", "cwes", "owaspTop10": [ {"id", "name"} ],
      "kev":  {"cve", "dateAdded", "dueDate", "ransomware"} or null,
      "epss": {"cve", "score", "percentile"} or null,
      "reasons", "reportedBy",
      "duplicates": [ {"tool", "ruleId", "severity", "score", "message", "location"} ],
      "baseline": "new", "disclosed", "raised", "lowered" or "unchanged",   (only with --baseline)
      "exception": {"state": "accepted" or "expired", "reason", "approvedBy", "expires", "ticket"}
                   or null   (only with --exceptions; also on the findings of "suppressed")
  } ],
  "exceptions": [ {"fingerprint", "cve", "package", "version", "rule", "path", "reason",
                   "approvedBy", "expires", "ticket", "matches", "stale", "partial"} ],
                                  (only with --exceptions; a key the entry does not use is null)
  "packages": {"schema": 1, "groups": [ ... ]},   (see "Grouping by package")
  "suppressed": [ ... ]   (only with --include-suppressed)
}
```

`package` is set for dependency findings: a CVE or other advisory whose package and version
fix-first could read from the message. `manifest` is the location's `uri`. With `--baseline`,
`summary` also has `"baseline": {"findings", "new", "disclosed", "raised", "lowered",
"unchanged", "fixed", "changed"}`, where `findings` is the number in the baseline and `changed`
is `true` if any of this run's findings is `new`, `disclosed` or `raised` (suppressed findings
are not counted), `false` otherwise: always the same as `new + disclosed + raised > 0`, at any
priority. Two urgent events leave a finding `unchanged`, so `changed` does not show them: a
suppression that was removed, when the baseline has the suppressed finding, and a second CVE of
one finding that enters CISA KEV when another already was in it. Reports from before `changed` was added have the counts
only. A baseline needs the
`priority` and `kev` of each finding, which every report from this version has; one without
them stops the run with exit code 3. SARIF output carries these counts, not yet a state
per result.

`fixFirstVersion` is the fix-first that made the report, or null for a build without a
version; the text report says it too, as "Ranked by fix-first 0.11.0" in its summary.
`run` says where the report came from, as the person or the workflow running fix-first gave it:
`date` is when the scan ran (`--run-date`), `id` the run (`--run-id`, for example the CI run
id) and `commit` the commit that was scanned (`--commit-sha`). The part is there only when at
least one of the three options is given, so a report made without them is the same as before.
A value that was not given is null. `date` is kept as given, a date such as `2026-12-26` or a UTC
time such as `2026-12-26T03:00:00Z`. `id` is up to 64 letters, digits and `. _ - : /`, `commit` 40
or 64 lower case hexadecimal characters; anything else is a usage error. fix-first never fills these
in itself, not even the date: it does not read the clock, so the same input and options give the
same report, byte for byte. The text and Markdown reports add one line to the summary, for
example `Scan run: date 2026-12-26, id 51984313310-1, commit 3bc246f2fc5c` (the commit is
shortened there, not in JSON).
`coverage` (new in 0.10.0) has one entry for each scanner run in the input files, in the order of
the files, and says what the run reports about itself, not what it found. Scanners differ in how
much they write, and a part that a run does not report is null, which is not the same as zero or
as a failure:

- `status` is what the run says about whether it ran: `failed` when it says its execution did not
  succeed or lists an error notification, `completed` when it says its execution succeeded and
  lists no error, and `unknown` when it says nothing about its execution. `completed` is the
  scanner's own statement; it does not say that the whole project was covered. `unknown` is never
  taken for a success.
- `results` is how many results the run lists. It is null when the run has no `results` array,
  SARIF's way of saying the tool did not report results; an empty array, a scan that found
  nothing, is 0.
- `executionSuccessful` is false when any invocation of the run says it did not succeed, true
  when every invocation says it did, and null otherwise, including a run without `invocations`.
- `notifications` is `{"errors", "warnings", "notes"}`, counted from the tool's execution and
  configuration notifications (a notification without a level is a warning, as in SARIF), or null
  when the run lists no notifications.
- `artifacts` is how many files the run lists in its `artifacts`, or null when it lists none.

Trivy, for example, writes none of the last three, so an empty report from Trivy has
`"results": 0`, status `unknown` and null for the rest: fix-first can say that Trivy found nothing,
but not that Trivy scanned anything. The part is always there, an empty list when no scanner file was read, and
fix-first's own reports among the input are not scanner runs. A run that says it did not succeed
gives a warning on standard error with the name of the file; the exit code is not changed. The
SARIF report has the same list in the `properties` of its run (`coverage`), not in SARIF's
`invocations`, which would describe the run of fix-first and not the scanner's. The text and Markdown reports add one line for each run,
for example `Scanner run: Trivy, status unknown, 0 results, files scanned not reported`. When there are
no findings, they add a note: if a run is not `completed` it names it and says that nothing here
shows that it scanned anything, and otherwise it says that `completed` does not mean the whole
project was scanned. Either way, no findings is not proof of a clean project.
`inputs` (new in 0.10.0) has the SHA-256 of what the report was made from, so that a report that is
kept can be checked against the files it came from:

- `sarif` has one entry for each scanner file, in the order given on the command line, with the
  file's `name` (the file name only, not the folder, so a report does not carry the paths of one
  machine) and its `sha256`. A report of fix-first among the input is not a scanner file and is not
  listed. `name` is null for input that is not a file.
- `kev` and `epss` are `{"sha256": ...}` for the KEV and EPSS files that were used, and null when
  no such file was given. The hash is of the file as it is on disk: a gzip file is hashed
  compressed.

A hash is 64 lower case hexadecimal characters of the bytes that were read, without any change
to line endings, so a file with CRLF line ends has another hash than the same file with LF. It is
computed while the file is read, so it is of the bytes that were used and not of a second read.
Changing one byte of a file changes the hash of that file and no other. The same values are in the
`properties` of the SARIF report (`inputs`). The text and Markdown reports do not show them. The
format stays `fix-first/1`, since a part was added and none changed.
`priority` is fix-first's verdict and `severity` the scanner's, both lower case. `score` is
the scanner's 0 to 10 score, or null when it gave none; `line` is null when the scanner gave
none. `fingerprints` identifies a finding across runs, keyed by version:

- `fixFirst/v1` includes the line of a code finding, so adding a line above the finding
  changes it.
- `fixFirst/v2` does not depend on the line, and is the SARIF report's identity (see
  [stable identity](sarif.md#sarif)). A dependency gets the same value as in v1. Any
  other finding gets tool, rule and file, plus the scanner's own line-independent identity
  when it gives one (CodeQL's `primaryLocationLineHash`, or SARIF `fingerprints` such as
  Semgrep's), and otherwise the message. Findings that are still alike, such as one rule twice
  in a file with the same message, are numbered by their order in the file. v2 is also what
  comparing reports will use ([#26](https://github.com/ronkatz72/fix-first/issues/26)).

For example, the known-exploited dependency findings with their KEV due dates:

```bash
jq -r '.findings[] | select(.kev) | "\(.kev.dueDate)  \(.cves[0])  \(.location.uri)"' report.json
```
