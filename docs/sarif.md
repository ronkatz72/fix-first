# SARIF

```bash
java -jar fix-first.jar --kev ... --epss ... --format sarif --output fix-first.sarif *.sarif
```

The file can be uploaded to GitHub code scanning with the `github/codeql-action/upload-sarif`
action, instead of uploading each scanner's file:

- **Severity follows the priority.** GitHub labels an alert critical, high, medium or low by
  the rule's `security-severity`. fix-first writes its priority there, so a HIGH finding
  raised because it is in KEV shows as critical. The scanner's score is kept when it falls in
  the same band, otherwise the middle of the band is used (9.5, 8.0, 5.5, 2.0).
- **One rule per priority.** GitHub reads the severity from the rule, so when findings of the
  same rule end up with different priorities, the rule is split: `sqli/high`, `sqli/medium`.
- **One rule per scanner.** GitHub also shows the rule's help text, which names the scanner.
  When two scanners use the same rule id (Trivy and OSV-Scanner both use the CVE) and their
  reports were not merged, each scanner gets its own rule: `Trivy/CVE-2023-34062`,
  `osv-scanner/CVE-2023-34062` (whitespace in a scanner's name is written as a dash). A rule id that only one scanner uses stays as the scanner wrote it.
- **Stable identity.** Each result has a `fixFirst/v2` fingerprint: for a dependency, the
  CVEs, package, version and manifest file name; otherwise the tool, rule and file, plus the
  scanner's own identity or the message, but not the line (see [JSON](json-format.md#json)). The same
  vulnerability keeps its fingerprint when another scanner reports it next time, and a code
  finding keeps its alert, with its history, when lines are added above it.
- **Why, in the message.** The scanner's message is followed by fix-first's verdict, for
  example `fix-first: critical (raised from high). In CISA KEV since 2023-03-10. Reported by
  Trivy, osv-scanner, grype.` The full ranking data is in each result's `properties`, in the
  JSON report's layout.
- **Where it came from.** With `--run-date`, `--run-id` or `--commit-sha`, the run's `properties`
  also have `run` with the three values, as in the [JSON report](json-format.md#json). fix-first
  does not write `automationDetails`: code scanning takes the upload's category from it (or from
  the `category` of the upload step), and an id from fix-first there would change which alerts
  belong together.
- **What each scanner run said about itself.** The run's `properties` have `coverage`, one
  entry for each scanner run in the input, as in the [JSON report](json-format.md#json): how many
  results it lists, whether it says it succeeded, its notifications and the files it lists, null
  for whatever it does not report.
- **What it was made from.** The run's `properties` have `inputs`, with the SHA-256 of each scanner
  file, of the KEV file and of the EPSS file, exactly as in the [JSON report](json-format.md#json),
  so a kept report can be checked against the files it came from. Names are file names, without the folder.
- **Exceptions.** A finding accepted by an [exception](exceptions.md) is still a result, and
  its alert stays open: code scanning does not read the `suppressions` of a result, and
  fix-first does not hide a finding. The message ends with `Accepted by A. Name until
  2027-03-31: reason`, and the result's `properties` have `exception`, as in the
  [JSON report](json-format.md#json). An exception that has expired adds `An exception for it
  expired on 2027-01-31.` to the message. The run's `properties` have `exceptions` with every
  entry, and the hash of the file is in `inputs`. Dismiss an alert in code scanning to close it
  there.
- **The scanner is named.** Code scanning shows every alert as detected by fix-first, so
  the message ends with `Found by Trivy.` (or `Reported by ...` for a merged finding), and
  the rule help says which scanner's rule it is and how its severity was set.
- CWEs become `external/cwe/cwe-89` tags, which GitHub shows, and OWASP categories become
  `owasp/A05:2025` tags, so code scanning can filter on them (`tag:owasp/A05:2025`). Suppressed findings are left
  out unless `--include-suppressed` is given; then they carry a SARIF `suppressions` entry.

Running `fix-first --format sarif --output fix-first.sarif *.sarif` a second time, the glob
also matches `fix-first.sarif` from the first run. fix-first skips its own reports in the
input, with a warning, and replaces the file (or, with `--keep-previous`, renames the old
one first): read as another scanner's output, the old report would bring back findings that
have since been fixed and count the others twice.
`--output` naming a scanner's file is refused, so a typo cannot overwrite a scan.
