# Command line

How to build and run fix-first from a shell. To use it in a GitHub workflow, see [GitHub Action](github-action.md).

## Quick start on Windows

With [Git](https://git-scm.com/download/win) installed, in PowerShell:

```powershell
winget install EclipseAdoptium.Temurin.21.JDK            # skip if java -version shows 21 or later
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned      # allow local scripts; see below
git clone https://github.com/ronkatz72/fix-first.git
cd fix-first
.\mvnw.cmd package
.\fix-first.ps1 src\test\resources\sarif\trivy.sarif
```

Open a new PowerShell window after installing Java, so it is on the `PATH`. The last command
ranks one of the sample scans in the repository with today's KEV and EPSS data; replace it
with your own SARIF files. The sections below explain each step.

## Building and running

Requires Java 21. Maven does not need to be installed: the Maven wrapper in the repository
downloads the pinned Maven version on first use and checks its SHA-256 before running it.
Build once:

```bash
./mvnw package          # Linux, macOS, Git Bash, WSL
```
```powershell
.\mvnw.cmd package      # Windows
```

Behind a corporate mirror, set `MVNW_REPOURL` to the mirror's Maven repository URL; the
SHA-256 check still applies to the Maven it downloads. The project's own dependencies follow
your Maven `settings.xml` as usual.

Then run one of the wrapper scripts:

```bash
./fix-first.sh semgrep.sarif trivy.sarif gitleaks.sarif        # Linux, macOS, Git Bash, WSL
```
```powershell
.\fix-first.ps1 semgrep.sarif trivy.sarif gitleaks.sarif       # Windows PowerShell or PowerShell 7
```

The scripts download today's CISA KEV catalog and EPSS scores into a cache directory (once a
day, over HTTPS, size and time limited) and pass them to the tool, so there is nothing to
download by hand. Every other argument goes through unchanged. If a download fails, they
fall back to the cached copy and say so.

| Variable | Effect |
|---|---|
| `FIX_FIRST_OFFLINE=1` | Never download. Use cached files if present, otherwise rank without them. |
| `FIX_FIRST_CACHE` | Cache directory. Default `%LOCALAPPDATA%\fix-first` on Windows, otherwise `$XDG_CACHE_HOME/fix-first` or `~/.cache/fix-first`. |
| `FIX_FIRST_JAR` | Path to the jar. Default `target/fix-first.jar` next to the script. |
| `FIX_FIRST_KEV_URL`, `FIX_FIRST_EPSS_URL` | HTTPS mirrors, for networks that cannot reach the sources. |

The scripts never pick up data files from the current directory. In CI that directory is
usually the repository being scanned, and files committed there should not be able to change
the ranking.

If Windows says that running scripts is disabled on this system, its execution policy blocks
all PowerShell scripts, which is the default on Windows client editions. Either run the script
once with `powershell -ExecutionPolicy Bypass -File .\fix-first.ps1 ...`, or allow local
scripts for your user (no administrator rights needed):

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

`RemoteSigned` runs scripts from a `git clone`, but still blocks unsigned scripts downloaded
through a browser. If you downloaded the repository as a ZIP, also run
`Unblock-File .\fix-first.ps1` after checking its contents.

## Running the jar directly

The scripts above fetch the data for you. Run the jar yourself when you want to choose the
data files, for example in an air-gapped network or to rerun an old scan with the data of
that day. The tool itself makes no network connections. It only reads the files you give it:

```bash
curl -sSfLO https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
curl -sSfLO https://epss.empiricalsecurity.com/epss_scores-current.csv.gz

java -jar target/fix-first.jar \
  --kev known_exploited_vulnerabilities.json \
  --epss epss_scores-current.csv.gz \
  semgrep.sarif trivy.sarif gitleaks.sarif
```

The data files are optional. Without them, findings are ranked by severity alone. Because
the data is read from disk, the tool works in air-gapped environments (copy the files in),
and a run is reproducible from its inputs.

Options:

| Option | Effect |
|---|---|
| `--kev FILE` | CISA Known Exploited Vulnerabilities catalog (JSON). |
| `--epss FILE` | FIRST EPSS scores (CSV, gzipped or not). |
| `--epss-threshold N` | EPSS score from 0 to 1 at which priority is raised. Default 0.1. |
| `--format FORMAT` | `text` (default), `markdown`, `json` or `sarif`. See [output formats](output-formats.md#output-formats). |
| `--output FILE` | Write the report to `FILE` instead of standard output. An existing file is replaced in one step, and only once the new report has been written completely: a failed run leaves the previous one. It may be a fix-first report that is also in the input (skipped as input), but not a scanner's file. |
| `--keep-previous` | Before replacing the `--output` file, rename it to `FILE.<date and time it was written>`, for example `fix-first.sarif.2026-12-10T12-31-05`. The date goes after the extension, so `*.sarif` does not match the kept copies. This happens only once the new report has been written; if it then cannot be moved into place, the previous one is moved back, and standard error says where it is. |
| `--baseline FILE` | Compare with the JSON report of an earlier run. See [comparing with a baseline](baseline.md#comparing-with-a-baseline). |
| `--run-date VALUE` | (New in 0.9.0.) Record when the scan ran: a date such as `2026-12-26` or a UTC time such as `2026-12-26T03:00:00Z`. fix-first does not read the clock, so there is no default. See [the `run` part of the JSON report](json-format.md#json). |
| `--exceptions FILE` | New in 0.12.0. A JSON file of exceptions: findings accepted until a date, with a reason and an approver. An accepted finding stays in the report and does not count for `--fail-on`, `--fail-on-new` and `--fail-on-raised`. Needs `--run-date`, because the day decides whether an exception still applies. See [exceptions](exceptions.md). |
| `--exceptions-soon DAYS` | New in 0.12.0. With `--exceptions`: the run says, on standard error, how many exceptions end within `DAYS` days of `--run-date`, from 0 to 3650. The default is 14. The report does not change. See [exceptions](exceptions.md#the-day-it-expires). |
| `--run-id TEXT` | Record an identifier of the run, such as the CI run id: up to 64 letters, digits and `. _ - : /`. |
| `--commit-sha SHA` | Record the commit that was scanned: 40 or 64 lower case hexadecimal characters. |
| `--include-suppressed` | Also list findings the scanner marked as suppressed, in a separate unranked section at the end. By default they are only counted. |
| `--by-package[=N]` | Add a "By package" section to the text or Markdown report, before the findings, that groups dependency findings by package. With `=N` it lists only the first `N` packages and says how many more there are. The value goes after an equals sign, as `--by-package 10` would read `10` as a file. See [grouping by package](packages.md#grouping-by-package). The JSON report always has all of them. |
| `--fail-on LEVEL` | Exit with 5 if any finding has a priority of `LEVEL` or above: `critical`, `high`, `medium`, `low` or `info`. The priority is fix-first's, so a HIGH finding that is in KEV counts as critical. Suppressed findings, and findings accepted by an [exception](exceptions.md), do not count. The report is written first, and the reason goes to standard error, with the findings that fail the build (up to ten, numbered as in the report), so the report is the same with or without this option. See [failing a build](github-action.md#failing-a-build). |
| `--fail-on-new LEVEL` | With `--baseline`: exit with 5 if a `new` finding has a priority of `LEVEL` or above. Without `--baseline` it is a usage error, because nothing could be new. See [failing a build](github-action.md#failing-a-build). |
| `--fail-on-raised LEVEL` | With `--baseline`: exit with 5 if a `disclosed` or `raised` finding has a priority of `LEVEL` or above. |
| `-h`, `--help` | Show help. |
| `--` | Treat every following argument as a file name. |

Example output, for the test fixtures `semgrep.sarif`, `trivy.sarif`, `checkmarx-one.sarif` and
`gitleaks.sarif` (EPSS values illustrative):

```
10 findings: 5 critical, 3 high, 2 medium, 0 low, 0 info
2 known to be exploited (CISA KEV), 0 raised in priority by exploitation data
Exploitation data: CISA KEV 2026.12.08 (2 CVEs), EPSS 2026-12-08 (4 CVEs, threshold 0.1)
Order within each level: known exploited (KEV) first, ransomware-related before others, then higher EPSS, then scanner score.
OWASP Top 10:2025 categories:
  A01 Broken Access Control           1
  A03 Software Supply Chain Failures  4
  A05 Injection                       1
  A07 Authentication Failures         2
  none                                2

  1. CRITICAL 10.0  [Trivy] CVE-2021-44228
     pom.xml:1
     CVE-2021-44228  KEV  EPSS 0.944 (top 0.1%)  A03:2025 Software Supply Chain Failures
     why: in CISA KEV since 2021-12-10, used in ransomware campaigns
     Package: org.apache.logging.log4j:log4j-core Installed Version: 2.14.1 ...
  2. CRITICAL  9.0  [Checkmarx One] CVE-2022-22965 (sca)
     pom.xml:1
     CVE-2022-22965  KEV  EPSS 0.944 (top 0.1%)  A03:2025 Software Supply Chain Failures
     why: in CISA KEV since 2022-04-04
     Maven-org.springframework:spring-beans-5.3.17 (CVE-2022-22965)
  3. CRITICAL  9.8  [Trivy] CVE-2022-42889
     pom.xml:1
     CVE-2022-42889  EPSS 0.850 (top 0.7%)  A03:2025 Software Supply Chain Failures
     ...
```

Text4Shell (CVE-2022-42889) has a higher CVSS score than Spring4Shell (CVE-2022-22965), but
only Spring4Shell is known to be exploited, so it comes first.

## Checking files against a report

(New in 0.10.0.) A report records the SHA-256 of the files it was made from (`inputs`, see the
[JSON format](json-format.md#json)). `fix-first verify` checks files against those hashes, so a
report that was kept can be tied to its inputs, for example to the scanner files that were saved as
artifacts of a CI run:

```
fix-first verify report.json trivy.sarif gitleaks.sarif --kev kev.json --epss epss.csv.gz
```

The first argument is the report, JSON or SARIF, written by fix-first 0.10.0 or later. The other
files are the scanner files, and `--kev` and `--epss` the data files. A report made with
`--exceptions` also records the [exceptions file](exceptions.md) (not released yet), which is
checked with `--exceptions FILE`; the line for it says `Exceptions file`. Each file is hashed the way
the report's hashes were made: the bytes as they are on disk, a gzip file compressed, no change to
line endings. The output has one line for each input:

```
match             trivy.sarif
different         gitleaks.sarif
not given         EPSS file
not in the report extra.sarif
1 of 4 inputs did not match.
```

- `match`: the file has the hash that the report records.
- `different`: a file of that name was given, and its hash is not the recorded one.
- `not given`: the report lists the input, and no such file was given.
- `not in the report`: a file was given that the report does not list.

A scanner file is matched with the report's entry of the same file name. When no file has that
name, an unused file with the same hash is taken, and the line says what it was given as, so a
copy that was renamed still matches (the GitHub Action, for example, is given other names than the
original files). Each file is used once, so two files with the same name from different folders are
matched in the order they are given, as in the report.

The exit code is 0 when everything matches, 6 when something is different or missing, 2 for a
usage error (including no files to check: nothing is never a success), and 3 when a file cannot be
read or the report has no input hashes, as with a report made by an older version.

Files are read in blocks and not held in memory, so size is no problem, only time: a file of a
gigabyte takes a few seconds to minutes, depending on the disk. A file of 32 MB or more is announced on
standard error first (`Hashing big.sarif (1.2 GB)...`), so a wait is not taken for a hang; the output on
standard output is the same with or without it. `Ctrl+C` stops `verify` at any time, and it never
changes a file.

`verify` shows that the files are the ones the report was made from. It does not show that the
report itself is unchanged: whoever can change the report can change the hashes in it. A scanner
file that is really called `verify` can be given as `./verify`.

## Writing the exceptions editor

New in 0.12.0. `fix-first editor <folder>` writes the page for editing the exceptions file into
`<folder>`, which must not exist yet or be empty:

```
java -jar fix-first.jar editor exceptions-editor
```

It prints the address of `index.html`, which you open in Chrome or Edge. The command starts no
server, opens no browser and reads no other file. Exit codes: 0 the files were written, 2 usage
error, 4 the files could not be written. See [exceptions](exceptions.md#the-editor). A scanner file
that is really called `editor` can be given as `./editor`.
