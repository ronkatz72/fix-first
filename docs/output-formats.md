# Output formats

`--format` chooses who the report is for. All four carry the same ranking.

| Format | For | Notes |
|---|---|---|
| `text` | people | The default, shown in [Command line](cli.md). Long messages are cut to one line. |
| `markdown` | pull request comments, the summary of a workflow run, files in a repository | The same as the text, with the packages as a table. See [Markdown](#markdown). |
| `json` | scripts, dashboards | Everything the text shows, untruncated, plus KEV dates, EPSS percentiles and each merged report. |
| `sarif` | GitHub code scanning, IDEs, anything that reads SARIF | One SARIF 2.1.0 file with each issue once, labelled by its priority. |

| Exit code | Meaning |
|---|---|
| 0 | Report written. |
| 2 | Usage error, for example an unknown option. |
| 3 | An input file could not be read. |
| 4 | The report could not be written. |
| 5 | Report written, and a `--fail-on`, `--fail-on-new` or `--fail-on-raised` condition was met by a finding that no [exception](exceptions.md) accepts. |
| 6 | Only for [`fix-first verify`](cli.md#checking-files-against-a-report): a file differs from the report's hash, or one is missing or extra. |

1 is not used: Java exits with 1 on an unexpected error, which should not look like a result.

## Markdown

`--format markdown` (new in 0.8.0) writes what the text report says, for a place where Markdown is shown: a
pull request comment, the summary of a workflow run, a file in a repository. The summary, the
findings and their order are the same, and `--by-package` and `--include-suppressed` work as
they do for the text. A line for each scanner run (new in 0.10.0) says what the run reports about
itself, with a status of failed, completed or unknown, and "not reported" when the run does not
say, as Trivy does not say whether it scanned anything; see [coverage](json-format.md#json). The packages are a table, which is easier to scan
than lines:

````markdown
## fix-first

- **2 findings:** 1 critical, 1 high, 0 medium, 0 low, 0 info
- Reported by scanner: `Trivy` 2
- Scanner run: `Trivy`, status unknown, 2 results, files scanned not reported
- 🔴 **1 known to be exploited (CISA KEV)**, 0 raised in priority by exploitation data

### By package

1 package, 2 findings

| Priority | Package | Findings | Vulnerabilities | Known exploited | EPSS up to | Fixed versions | Manifest |
|---|---|---:|---:|---:|---:|---|---|
| CRITICAL | `org.example:lib 1.0` (`maven`) | 2 | 2 | 🔴 **KEV (1)** | 0.944 | `Trivy` `1.2`, `1.4` | `pom.xml` |

### Findings

1. **CRITICAL**, score 9.8: `[Trivy] CVE-2024-0001`
   - Location: `pom.xml:1`
   - Details: `CVE-2024-0001`, 🔴 **KEV**, EPSS 0.944 (top 0.1%), A03:2025 Software Supply Chain Failures
   - Message: `Package: org.example:lib Installed Version: 1.0 Vulnerability CVE-2024-0001 ...`
````

- **Scanner text is never rendered.** A message, rule id, tool name, path, package name or
  version comes from a scanner's file, and Markdown shows more than a terminal does: a link
  that looks like part of the report, an image that tells its server who opened the page, an
  `@name` that notifies someone. So every such value is in a code span, where none of that is
  shown, and only fix-first's own words are Markdown. A value with backticks gets a longer
  fence, and a value is one line without control characters, as in the text report.
- **What is known to be exploited is marked 🔴.** Markdown has no colour, and HTML is left out,
  so the mark is a red circle, with the word KEV next to it for a viewer that shows no emoji. It
  stands in the summary line, in the "Known exploited" cell of a package (with the number of
  vulnerabilities in CISA KEV, `-` for none) and in the details of a finding. The text report has no mark.
- **A pipe in a table cell is shown as `¦`**, since a pipe would end the cell.
- The whole report is written: nothing is cut, and `--by-package=N` shortens only the table. A
  long report can be longer than the 65,536 characters GitHub allows in a comment. The action
  cuts it between findings for the run's page and for the
  [pull request comment](github-action.md#comment-on-the-pull-request).
- Lines end with `\n` and the file is UTF-8, on every platform.
