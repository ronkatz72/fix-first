# fix-first

[![CI](https://github.com/ronkatz72/fix-first/actions/workflows/ci.yml/badge.svg)](https://github.com/ronkatz72/fix-first/actions/workflows/ci.yml)

**Prioritize security findings from SARIF scanners using EPSS and CISA KEV.**

Security teams run several scanners: one for code, one for dependencies, one for secrets.
Each produces its own list, in its own format, with its own idea of severity. The result is
hundreds of findings and no clear answer to the only question that matters on Monday
morning: *what do we fix first?*

`fix-first` reads the standard output format most scanners share
([SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)),
normalizes the findings into one list, and ranks them by real-world exploitation: whether a
vulnerability is known to be exploited ([CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog))
and how likely it is to be ([EPSS](https://www.first.org/epss/)).

## Why fix-first

Severity alone does not say where to start. A CVSS score of 7.0 or higher covers about a
quarter of all published CVEs, while CISA's KEV catalog has added about 1,100 entries since
mid-2022, out of more than 430,000 CVEs. fix-first reads the SARIF files your scanners write,
merges them into one list and ranks it by KEV listing and EPSS, so the findings that attackers
are already using come first.

KEV gains entries every week, so run fix-first on a schedule, not once. In
[kev-lookback](https://github.com/ronkatz72/kev-lookback), a small analysis of the 1,130 KEV
entries added since June 2022, 53% were added within a month of the CVE's publication. For
those, EPSS gave little warning: a week before the listing, only about 2% had a score of 0.1
or higher. KEV announces a CVE only once it is listed, so the sooner you run fix-first after
that, the shorter the time a known-exploited vulnerability sits unnoticed in your list.

![How old a CVE was when CISA added it to KEV: 41% within a week, 53% within a month](docs/age_share.png)

fix-first does not know whether a vulnerable component is reachable in your environment, so a
high rank means "most likely to be attacked", not "exposed here".

## Quick start: GitHub Action

After your scanners have written their SARIF files, rank them and upload the result to
GitHub code scanning:

```yaml
permissions:
  contents: read
  security-events: write   # to upload to code scanning

steps:
  # ... your scanners, writing semgrep.sarif, trivy.sarif, gitleaks.sarif ...

  - uses: ronkatz72/fix-first@v0.7.0
    with:
      sarif: |
        semgrep.sarif
        trivy.sarif
        gitleaks.sarif

  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: fix-first.sarif
      category: fix-first
```

Each issue becomes one code scanning alert, with fix-first's priority as its severity and
the reason in its message, for example *"fix-first: critical (raised from high). In CISA KEV
since 2023-03-10. Found by Trivy."* The action downloads the release jar, checks its signed build attestation and
fetches today's KEV and EPSS data. It runs on Linux, Windows and macOS runners. The start of
the report is also shown on the workflow run's page, which needs no code scanning: useful in
a private repository, where code scanning needs a GitHub license.

For production, pin actions to a full commit SHA rather than a tag. This repository's
release tags cannot be moved or deleted, but that is a promise you would be taking on trust.
Each [release](https://github.com/ronkatz72/fix-first/releases) page opens with the `uses:`
line pinned by its commit SHA, ready to copy, and the commands to verify the jar.
See [GitHub Action](#github-action) for all inputs, and the
[live demo repository](https://github.com/ronkatz72/fix-first-vulnerable-demo) for the
alerts it produces.

## Why another tool?

Vulnerability management platforms, such as the open-source
[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) or commercial ASPM products,
collect findings from many scanners into a central server with a database, users and
workflows. That is the right choice for a security team tracking a whole portfolio over time.

fix-first does one narrower job, at the other end of the pipeline:

- **One command, no infrastructure.** A single jar, and a script for each shell that fetches
  the KEV and EPSS data, caches it for the day and runs the jar. No server, database or
  account to set up.
- **Runs where the code is built.** In a CI job or on a laptop, on the scan results of that
  build, and prints the answer next to the build log.
- **Explains its ranking.** Every change from the scanner's severity comes with a reason, such
  as "in CISA KEV since 2021-12-10, used in ransomware campaigns".
- **Reproducible and offline.** The jar itself makes no network connections: all inputs,
  including the KEV and EPSS data, are files. The same inputs always give the same ranking,
  also in air-gapped environments, where you copy the data files in or point the scripts at
  an internal mirror.
- **Treats scanner output as untrusted.** See [security considerations](#security-considerations).

It can complement a platform rather than replace it: a developer sees what to fix first in
the build, while the platform keeps the long-term record.

## Status

Active development. What works today:

- [x] Read SARIF from any scanner (see [tested scanners](#tested-scanners))
- [x] Normalize severity across tools (SARIF `level` and the numeric `security-severity` score)
- [x] Extract CWE and CVE identifiers from rule ids and tags, and from messages when those name none
- [x] Respect scanner suppressions (inline ignores, baselines, skip annotations)
- [x] Rank leaked secrets by credential type when the scanner gives no severity
- [x] Merge several scans into one ranked list
- [x] Flag vulnerabilities known to be exploited ([CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog))
- [x] Rank by real-world exploit likelihood ([EPSS](https://www.first.org/epss/))
- [x] Detect the same issue reported by more than one tool ([how](#how-duplicates-are-merged))
- [x] Label findings with their OWASP Top 10:2025 category ([how](#owasp-top-10-categories))
- [x] Reports as JSON for scripts and as SARIF for GitHub code scanning ([formats](#output-formats))
- [x] Compare with a previous report: what is new, or more urgent, since the last run on main ([#26](https://github.com/ronkatz72/fix-first/issues/26))
- [x] Group dependency findings by package, to show which upgrade to make first ([#43](https://github.com/ronkatz72/fix-first/issues/43))
- [ ] Markdown and HTML reports
- [x] Releases with a signed build attestation, and a [GitHub Action](#github-action)
- [x] End-to-end demo in CI against a deliberately vulnerable application ([below](#demo-on-real-scanner-output))
- [ ] Read non-SARIF formats, starting with Sonatype Lifecycle (Nexus IQ) policy reports

## Usage

### Quick start on Windows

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

### Downloading a release

Each [release](https://github.com/ronkatz72/fix-first/releases) has the runnable jar and its
SHA-256. To check that a jar was built by this repository's release workflow, from `main`,
and not changed since (needs the [GitHub CLI](https://cli.github.com/)):

```
gh attestation verify fix-first-0.7.0.jar --repo ronkatz72/fix-first --signer-workflow ronkatz72/fix-first/.github/workflows/release.yml
```

One line, so it works the same in bash and PowerShell.

The attestation is signed with Sigstore and records the commit and the workflow run that
built the jar. With the jar downloaded, set `FIX_FIRST_JAR` to its path to use the wrapper
scripts below without building.

The build is reproducible: every file in the jar carries a fixed time set
in `pom.xml` instead of the build time, so building a release's tag gives the same bytes. You
can rebuild a release yourself and compare, without trusting GitHub at all:

```bash
git clone -c core.autocrlf=false https://github.com/ronkatz72/fix-first.git && cd fix-first
git checkout v0.7.0
./mvnw package -DskipTests
sha256sum target/fix-first.jar        # the same as in the release's SHA256SUMS
```
```powershell
git clone -c core.autocrlf=false https://github.com/ronkatz72/fix-first.git; cd fix-first
git checkout v0.7.0
.\mvnw.cmd package -DskipTests
Get-FileHash target\fix-first.jar     # the same as in the release's SHA256SUMS
```

Use Java 21, as the release does (Eclipse Temurin); another compiler version can produce
different class files. On Windows two things could change the jar's bytes, and both are
handled:

- Git converts text files to CRLF on checkout. `.gitattributes` keeps the data files that
  are copied into the jar at LF, and `-c core.autocrlf=false` makes sure of it.
- Maven writes `pom.properties` with the platform's line endings. The build therefore leaves
  the Maven descriptor (`META-INF/maven/.../pom.xml` and `pom.properties`) out of the jar:
  `addMavenDescriptor` is `false` in `pom.xml`. fix-first reads its version from the
  manifest, not from the descriptor.

CI builds every commit twice and checks that the jars are identical, and the
[Action check](.github/workflows/action-check.yml) workflow rebuilds the current release from
its tag every week, on Linux, Windows and macOS, and compares it with SHA256SUMS.

### Building and running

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

### Running the jar directly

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
| `--format FORMAT` | `text` (default), `markdown`, `json` or `sarif`. See [output formats](#output-formats). |
| `--output FILE` | Write the report to `FILE` instead of standard output. An existing file is replaced in one step, and only once the new report has been written completely: a failed run leaves the previous one. It may be a fix-first report that is also in the input (skipped as input), but not a scanner's file. |
| `--keep-previous` | Before replacing the `--output` file, rename it to `FILE.<date and time it was written>`, for example `fix-first.sarif.2026-12-10T12-31-05`. The date goes after the extension, so `*.sarif` does not match the kept copies. This happens only once the new report has been written; if it then cannot be moved into place, the previous one is moved back, and standard error says where it is. |
| `--baseline FILE` | Compare with the JSON report of an earlier run. See [comparing with a baseline](#comparing-with-a-baseline). |
| `--include-suppressed` | Also list findings the scanner marked as suppressed, in a separate unranked section at the end. By default they are only counted. |
| `--by-package[=N]` | Add a "By package" section to the text or Markdown report, before the findings, that groups dependency findings by package. With `=N` it lists only the first `N` packages and says how many more there are. The value goes after an equals sign, as `--by-package 10` would read `10` as a file. See [grouping by package](#grouping-by-package). The JSON report always has all of them. |
| `--fail-on LEVEL` | Exit with 5 if any finding has a priority of `LEVEL` or above: `critical`, `high`, `medium`, `low` or `info`. The priority is fix-first's, so a HIGH finding that is in KEV counts as critical. Suppressed findings do not count. The report is written first, and the reason goes to standard error, so the report is the same with or without this option. See [failing a build](#failing-a-build). |
| `--fail-on-new LEVEL` | With `--baseline`: exit with 5 if a `new` finding has a priority of `LEVEL` or above. Without `--baseline` it is a usage error, because nothing could be new. See [failing a build](#failing-a-build). |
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

### GitHub Action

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
([what GitHub shows](#sarif)). Pin the action to a full commit SHA, as for any action: a tag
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
| `summary` | `true` | Show the start of the report on the workflow run's page, as the [Markdown report](#markdown): its summary, the first 10 packages as a table and the first 20 findings. The packages come before the findings, as the report lists them with `--by-package=10`; an `args` with `--by-package` is replaced for the page. A report that is longer is cut between findings, below 60,000 characters, and a last line says how many findings are not shown. This needs no code scanning, so it also works in private repositories without a code scanning license. Every value from a scanner is in a code span, so it cannot add links or images to the page. `false` turns it off. |

The output `report` is the report's path. Every input reaches the action's scripts through
environment variables, never through the script text, so input values cannot run commands.

### Failing a build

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
([how](#comparing-with-a-baseline)) and use:

- `--fail-on-new LEVEL`: a `new` finding at `LEVEL` or above fails the build.
- `--fail-on-raised LEVEL`: a `disclosed` or `raised` finding at `LEVEL` or above fails the
  build. `lowered` and `fixed` never do.

They combine with each other and with `--fail-on`, for example
`--baseline baseline.json --fail-on-new high --fail-on-raised high`. Each reason goes to
standard error on its own line, for example
`failing: 1 new finding at high or above (--fail-on-new high)`. A suppressed finding never
counts. The upload step needs `if: ${{ !cancelled() }}` here as well.

### Comparing with a baseline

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

### In GitHub Actions

The workflow of the [demo repository](https://github.com/ronkatz72/fix-first-vulnerable-demo/blob/main/.github/workflows/scan.yml)
does this with the Action. Main writes the baseline as JSON and keeps it as an artifact:

```yaml
- name: Write the baseline
  if: github.ref == 'refs/heads/main'
  uses: ronkatz72/fix-first@<commit SHA> # v0.7.0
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
- uses: ronkatz72/fix-first@<commit SHA> # v0.7.0
  with:
    args: ${{ steps.baseline.outputs.args }}
    sarif: scanner.sarif
- uses: github/codeql-action/upload-sarif@<commit SHA>
  if: ${{ !cancelled() }}
  with:
    sarif_file: fix-first.sarif
```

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

## Output formats

`--format` chooses who the report is for. All four carry the same ranking.

| Format | For | Notes |
|---|---|---|
| `text` | people | The default, shown above. Long messages are cut to one line. |
| `markdown` | pull request comments, the summary of a workflow run, files in a repository | The same as the text, with the packages as a table. See [Markdown](#markdown). |
| `json` | scripts, dashboards | Everything the text shows, untruncated, plus KEV dates, EPSS percentiles and each merged report. |
| `sarif` | GitHub code scanning, IDEs, anything that reads SARIF | One SARIF 2.1.0 file with each issue once, labelled by its priority. |

| Exit code | Meaning |
|---|---|
| 0 | Report written. |
| 2 | Usage error, for example an unknown option. |
| 3 | An input file could not be read. |
| 4 | The report could not be written. |
| 5 | Report written, and a `--fail-on`, `--fail-on-new` or `--fail-on-raised` condition was met. |

1 is not used: Java exits with 1 on an unexpected error, which should not look like a result.

### Markdown

`--format markdown` writes what the text report says, for a place where Markdown is shown: a
pull request comment, the summary of a workflow run, a file in a repository. The summary, the
findings and their order are the same, and `--by-package` and `--include-suppressed` work as
they do for the text. The packages are a table, which is easier to scan than lines:

````markdown
## fix-first

- **2 findings:** 1 critical, 1 high, 0 medium, 0 low, 0 info
- Reported by scanner: `Trivy` 2
- **1 known to be exploited (CISA KEV)**, 0 raised in priority by exploitation data

### By package

1 package, 2 findings

| Priority | Package | Findings | Vulnerabilities | Known exploited | EPSS up to | Fixed versions | Manifest |
|---|---|---:|---:|---:|---:|---|---|
| CRITICAL | `org.example:lib 1.0` (`maven`) | 2 | 2 | 1 | 0.944 | `Trivy` `1.2`, `1.4` | `pom.xml` |

### Findings

1. **CRITICAL**, score 9.8: `[Trivy] CVE-2024-0001`
   - Location: `pom.xml:1`
   - Details: `CVE-2024-0001`, **KEV**, EPSS 0.944 (top 0.1%), A03:2025 Software Supply Chain Failures
   - Message: `Package: org.example:lib Installed Version: 1.0 Vulnerability CVE-2024-0001 ...`
````

- **Scanner text is never rendered.** A message, rule id, tool name, path, package name or
  version comes from a scanner's file, and Markdown shows more than a terminal does: a link
  that looks like part of the report, an image that tells its server who opened the page, an
  `@name` that notifies someone. So every such value is in a code span, where none of that is
  shown, and only fix-first's own words are Markdown. A value with backticks gets a longer
  fence, and a value is one line without control characters, as in the text report.
- **A pipe in a table cell is shown as `¦`**, since a pipe would end the cell.
- The whole report is written: nothing is cut, and `--by-package=N` shortens only the table. A
  long report can be longer than the 65,536 characters GitHub allows in a comment. The summary
  of the action cuts it between findings; cutting it for a comment is still open in
  [#67](https://github.com/ronkatz72/fix-first/issues/67).
- Lines end with `\n` and the file is UTF-8, on every platform.

### JSON

The layout is versioned by the `format` field (`fix-first/1`); within a version, fields are
only added, never renamed or removed.

```text
{
  "format": "fix-first/1",
  "fixFirstVersion": "0.7.0" or null,
  "summary": { "findings", "byPriority": {"critical", "high", ...}, "knownExploited",
               "raised", "duplicatesMerged", "byTool": {"Trivy": 5, ...}, "suppressed",
               "owaspTop10": {"A01:2025", ..., "A10:2025", "none"} },
  "intel":   { "kev": {"version", "cves"} or null,
               "epss": {"scoreDate", "cves", "threshold"} or null },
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
      "baseline": "new", "disclosed", "raised", "lowered" or "unchanged"   (only with --baseline)
  } ],
  "packages": {"schema": 1, "groups": [ ... ]},   (see "Grouping by package")
  "suppressed": [ ... ]   (only with --include-suppressed)
}
```

`package` is set for dependency findings: a CVE or other advisory whose package and version
fix-first could read from the message. `manifest` is the location's `uri`. With `--baseline`,
`summary` also has `"baseline": {"findings", "new", "disclosed", "raised", "lowered",
"unchanged", "fixed"}`, where `findings` is the number in the baseline. A baseline needs the
`priority` and `kev` of each finding, which every report from this version has; one without
them stops the run with exit code 3. SARIF output carries these counts, not yet a state
per result.

`fixFirstVersion` is the fix-first that made the report, or null for a build without a
version; the text report says it too, as "Ranked by fix-first 0.7.0" in its summary.
`priority` is fix-first's verdict and `severity` the scanner's, both lower case. `score` is
the scanner's 0 to 10 score, or null when it gave none; `line` is null when the scanner gave
none. `fingerprints` identifies a finding across runs, keyed by version:

- `fixFirst/v1` includes the line of a code finding, so adding a line above the finding
  changes it.
- `fixFirst/v2` does not depend on the line, and is the SARIF report's identity (see
  [stable identity](#sarif)). A dependency gets the same value as in v1. Any
  other finding gets tool, rule and file, plus the scanner's own line-independent identity
  when it gives one (CodeQL's `primaryLocationLineHash`, or SARIF `fingerprints` such as
  Semgrep's), and otherwise the message. Findings that are still alike, such as one rule twice
  in a file with the same message, are numbered by their order in the file. v2 is also what
  comparing reports will use ([#26](https://github.com/ronkatz72/fix-first/issues/26)).

For example, the known-exploited dependency findings with their KEV due dates:

```bash
jq -r '.findings[] | select(.kev) | "\(.kev.dueDate)  \(.cves[0])  \(.location.uri)"' report.json
```

### Grouping by package

A dependency is usually fixed by upgrading a package, not by fixing one CVE at a time, so the
JSON report has a `packages` section that groups the dependency findings by package, and the
text report has the same with `--by-package`, or `--by-package=10` for the first ten. It does
not change the order of the findings, their priority or their fingerprints.
The `packages` section and `--by-package` need 0.6.0 or later.

A group is an ecosystem, a package name and an installed version. The same package in several
manifests is one group that lists all of them. Packages that differ in version, or in Maven
group, stay separate. The ecosystem comes from what the scanner says (Grype and Checkmarx One
name it) and otherwise from the manifest, so `pom.xml` is Maven and `package-lock.json` is npm.
When neither tells, the package is only grouped with one of exactly the same name. Grype names
a Java package by its artifact id alone, so its finding joins the Maven group with the same
artifact and version, but only when there is exactly one; otherwise it stays a group of its own
instead of guessing. Code findings are not grouped.

The groups are ordered by the highest priority of their findings, then by how many known
exploited (KEV) CVEs they have, then by how many findings, then by name, so the output is stable.
There is no score of a package of its own.

```
By package (2 packages, 13 findings):
  CRITICAL  com.thoughtworks.xstream:xstream 1.4.5 (maven): 12 findings, 11 vulnerabilities, 2 known exploited, EPSS up to 0.972, pom.xml
            fixed versions reported: Trivy 1.4.15, 1.4.20 (for 11 of 12 findings, none reported for 1)
  HIGH      org.example:lib 1.0 (maven): 1 finding, 1 vulnerability, pom.xml
  A fixed version closes what the scanners found in the installed one. No scanner checked the fixed version itself, so scan again after upgrading.
```

In JSON each group has `ecosystem` (null when not known), `name`, `version`, `priority`,
`findings`, `vulnerabilities`, `byPriority`, `knownExploited`, `maxEpss` (null when no finding
has a score, never 0), `manifests`, `scanners`, `fixedVersions` and `fingerprints`, the `fixFirst/v2` fingerprints
of its findings, to look them up in `findings`. `manifests` are for reading: the paths are
cleaned (forward slashes, no `file://`, no leading `./` or `/`), so they can differ from
`location.uri` and `package.manifest` of the findings, which stay as the scanner wrote them. `packages.schema` is the version of this section
and is 1.

The counts are as exact as the data. `vulnerabilities` counts every CVE that the reports of the
package's findings name, or the rule id of a finding with none. Ids that a scanner gives for the
same vulnerability count once: the GHSA id that OSV-Scanner lists with a CVE (in the rule's
`deprecatedIds` and in "also known as" in its message), and the GHSA id in the rule id of Grype,
so a vulnerability that one scanner reports as a CVE and another as a GHSA id is one. Nothing is
looked up: an alias that no scanner names is not known. A finding that names several CVEs counts
each of them, and its aliases are not used, because they could belong to any of the CVEs.

`knownExploited` counts the vulnerabilities with a CVE in the KEV catalog given with `--kev`,
whichever CVE of the finding ranked it. Without `--kev` it is zero.

#### Fixed versions

`fixedVersions` has what the scanners reported as the fix, as they reported it. Nothing is
looked up, and only two scanners say anything: Trivy in the message of a result (`Fixed Version:`)
and Grype in the description of its rule ("an available fix in versions ..."). OSV-Scanner and
Checkmarx One name no version. For every scanner that said anything there is an entry:

```json
"fixedVersions": [
  {"scanner": "Trivy", "versions": ["1.4.15", "1.4.20"],
   "findingsWithFix": 11, "noFixReported": 1, "noInformation": 0}
]
```

`noFixReported` counts the findings for which the scanner said that there is no fix, and
`noInformation` those for which it said nothing. They are not the same, so a scanner that only
ever says nothing has no entry at all: its absence means that it gave no information, not that
there is no fix. Versions from different scanners are listed apart and are not merged, as they
can differ.

Every vulnerability has its own fixed versions, so `versions` is all the versions that the
scanner named for any finding of the package, in the order of their numbers (1.9 before 1.10).
That order does not say which is newest, and fix-first does not say that one upgrade resolves
every finding of a package; whether it does is for you to check, with the scanner's own report.

A fixed version is necessary, not sufficient. The scanners looked at the version that is
installed, so a fixed version closes what they found in it and nothing is known about the fixed
version itself: a release that fixes one vulnerability can have another. (log4j-core 2.15.0
fixed Log4Shell and had a vulnerability of its own, fixed in 2.16.0.) The text report says so
under the packages whenever it shows a fixed version. After an upgrade, run the scanners and
fix-first again; with a `--baseline`, anything new in the upgraded package is shown as new.

### SARIF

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
  scanner's own identity or the message, but not the line (see [JSON](#json)). The same
  vulnerability keeps its fingerprint when another scanner reports it next time, and a code
  finding keeps its alert, with its history, when lines are added above it.
- **Why, in the message.** The scanner's message is followed by fix-first's verdict, for
  example `fix-first: critical (raised from high). In CISA KEV since 2023-03-10. Reported by
  Trivy, osv-scanner, grype.` The full ranking data is in each result's `properties`, in the
  JSON report's layout.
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

## Demo on real scanner output

The [Demo workflow](https://github.com/ronkatz72/fix-first/actions/workflows/demo.yml) runs
five real scanners on a pinned commit of [OWASP WebGoat](https://github.com/WebGoat/WebGoat),
a deliberately vulnerable Java application, and ranks their output with today's KEV and EPSS
data:

| Scanner | Looks at | Found |
|---|---|---|
| Semgrep (`p/java` rules) | the code | SQL injection, XXE, path traversal, open redirect, ... |
| Trivy | the dependencies in `pom.xml` | known CVEs, most of them in an old XStream kept for a lesson |
| OSV-Scanner | the same dependencies, with Google's OSV.dev database | the same CVEs as Trivy, on purpose, to show tools reporting the same issue |
| Grype | the same dependencies again, with Anchore's database | a third report of many of them |
| Gitleaks | committed secrets | private keys, JWTs and API keys used in the lessons |

Each scanner runs in its own job, in parallel. The workflow runs weekly and on demand, and
each run's summary page shows the full report; the SARIF
files are attached to the run. The start of the report from 10 December 2026:

```text
98 findings: 14 critical, 75 high, 9 medium, 0 low, 0 info
91 duplicate reports merged: the same issue reported by more than one tool is listed once
1 known to be exploited (CISA KEV), 19 raised in priority by exploitation data
Exploitation data: CISA KEV 2026.12.09 (1821 CVEs), EPSS 2026-12-09 (423977 CVEs, threshold 0.1)

  1. CRITICAL  8.6  [Trivy] CVE-2021-39144
     pom.xml:333
     CVE-2021-39144  KEV  EPSS 0.982 (top 0.1%)
     reported by: Trivy, osv-scanner, grype
     why: raised from HIGH: in CISA KEV since 2023-03-10
  2. CRITICAL  8.1  [Trivy] CVE-2020-26217
     pom.xml:333
     CVE-2020-26217  EPSS 0.850 (top 0.3%)
     reported by: Trivy, osv-scanner, grype
     why: raised from HIGH: EPSS 0.850 is at or above the 0.1 threshold
```

The one finding attackers are known to exploit was rated HIGH by the scanner, and is now
first, ahead of a 9.8 with less evidence of exploitation. The five scanners made 189 reports;
all 55 of OSV-Scanner's and all 36 of Grype's were also reported by Trivy, so 98 issues remain.

From 0.7.0, a report also says how many findings each scanner reported, in a line such as
`Reported by scanner: Trivy 5, grype 4, osv-scanner 3`, and in `summary.byTool` of the JSON
report. An issue that several scanners reported counts for each of them, so the counts add up to
the findings plus the duplicates that were merged. A scanner that is missing from the line
reported nothing in the findings that are listed.

The scanners run from releases pinned by our own SHA-256 (Trivy, OSV-Scanner, Grype, Gitleaks) or image digest
(Semgrep), not by version tag: in March 2026 a compromised Trivy release was published with
matching checksums, and the tags of its GitHub Action were moved to malicious commits.
WebGoat's code is only read, never built or run.

## How priority is decided

A scanner's severity says how bad a vulnerability would be if exploited. It does not say
whether anyone exploits it: many CVSS 9.8 vulnerabilities never are, while some lower-scored
ones are used in ransomware campaigns. fix-first turns severity into a **priority**:

| Evidence | Effect on priority |
|---|---|
| A CVE of the finding is in [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | **Critical**, whatever the severity |
| [EPSS](https://www.first.org/epss/) score at or above the threshold (default 0.1) | Raised one level |
| Low or missing EPSS score | No change. EPSS predicts exploitation of the CVE in general, not in your application, so a low score is not evidence of safety. |
| No CVE (code issues, secrets, misconfigurations) | No change |

Exploitation data only raises priority, never lowers it. The report says *why* a priority
differs from the scanner's severity.

"A CVE of the finding" means a CVE the finding is about: named in its rule id or tags, or,
when those name none, in its message. A description that mentions other CVEs does not count:
Trivy describes CVE-2021-45046 as an incomplete fix for CVE-2021-44228, and ranking it by
Log4Shell's KEV entry and EPSS score would rank it by a different vulnerability.

**Order within a priority level:**

1. In KEV before not in KEV
2. Among KEV entries, those used in ransomware campaigns first
3. Higher EPSS score
4. Higher scanner score

KEV comes before EPSS because they answer different questions. KEV is evidence: CISA lists a
CVE only once exploitation has been observed. EPSS is a prediction of exploitation in the next
30 days. Evidence outranks a prediction, so with live data a KEV finding with EPSS 0.996 is
listed before a non-KEV finding with EPSS 0.999. Near the top, such differences in EPSS are
small anyway, which is why the report also shows the EPSS percentile: "top 0.1%" means the
score is higher than that of 99.9% of all scored CVEs.

The EPSS threshold of 0.1 means "at least a 10% chance of exploitation in the next 30 days".
Raise it to be stricter, lower it to be more cautious.

## OWASP Top 10 categories

Each finding is labelled with its [OWASP Top 10:2025](https://owasp.org/Top10/2025/)
category, for example `A05:2025 Injection` for a CWE-89 SQL injection, and the summary counts
the findings in each, with the category's name (all the test fixtures together):

```text
OWASP Top 10:2025 categories:
  A01 Broken Access Control           1
  A03 Software Supply Chain Failures  6
  A05 Injection                       2
  A07 Authentication Failures         2
  none                                4
```

The category is a label for reporting and filtering. It never changes a finding's priority
or its place in the list. The Top 10 is an awareness document, ranked by how many
applications had a weakness, and OWASP says it is not a ranking of likelihood or impact. So
whether a weakness is in A01 or A05 says nothing about how dangerous a given finding is;
KEV and EPSS do.

How a finding gets its category:

- **By its CWEs,** with OWASP's own list of the CWEs mapped to each category: 249 CWEs, taken
  from the category pages in the [OWASP Top 10 repository](https://github.com/OWASP/Top10).
  [`owasp-top10-mapping.sh`](.github/scripts/owasp-top10-mapping.sh) regenerates the data
  file from a given commit there, so the mapping can be checked against its source. A
  finding with CWEs in two categories gets both.
- **A vulnerable dependency** (a CVE reported for a package) is CWE-1395, "Dependency on
  Vulnerable Third-Party Component", which OWASP maps to A03 Software Supply Chain Failures.
  It also gets the categories of the vulnerability's own CWEs, when the scanner gives them.
- **A secret** found by a secret scanner is CWE-798, "Use of Hard-coded Credentials", in A07
  Authentication Failures.
- A finding without a CWE, such as most infrastructure checks, has no category and is
  counted as `none`.

Two notes on OWASP's data. The A03 list names "CWE-447 Use of Obsolete Function", but that
title is CWE-477's, and the A03 text names CWE-477; fix-first maps CWE-477. And OWASP's
introduction speaks of 248 CWEs, while the ten category lists hold 249 different ones.

## How duplicates are merged

Running more than one scanner of a kind is common, and they overlap: on the demo, Trivy,
OSV-Scanner and Grype report the same XStream CVEs. fix-first lists each issue once, with every tool
that reported it:

```text
  1. CRITICAL 10.0  [Trivy] CVE-2021-44228
     pom.xml:1
     CVE-2021-44228  KEV  EPSS 0.944 (top 0.1%)
     reported by: Trivy, osv-scanner
```

Two findings are merged only when they come from different tools and are clearly the same
issue:

| Kind | Same issue when |
|---|---|
| Dependencies | they share a CVE, or a GHSA id that a scanner gives as the same vulnerability's alias (OSV-Scanner, Grype), and name the same package, the same version and the same manifest file. Lines are ignored, because OSV-Scanner gives none. |
| Code | they share a CWE and point to the same line of the same file. |
| Secrets | both come from a secret scanner and point to the same line of the same file. |

"Same file" allows for tools reporting from different roots: `pom.xml` and
`/home/runner/work/app/pom.xml` match, `a/pom.xml` and `b/pom.xml` do not. SARIF has no field
for the package, so it is read from the message, in the formats of Trivy, OSV-Scanner, Grype
and Checkmarx One; findings from other dependency scanners are not merged until their format
is added. Grype names Java packages without their group (`xstream`, not
`com.thoughtworks.xstream:xstream`), so a name without a group matches the same artifact with
one; two names that both have a group must match in full. Run Grype with `--by-cve`: by
default it reports GitHub advisory ids for Java, which KEV and EPSS do not know.

Every rule errs on the side of not merging. A missed duplicate costs one extra line in the
report; a wrong merge hides a separate piece of work. So the same CVE in Jackson 2 and in
Jackson 3 stays two findings (two upgrades), and a tool reporting something twice is left
alone. The merged finding keeps the highest priority and score of its reports, and the most
precise location: Grype writes line 1 for every dependency, Trivy the line that declares it.

## Tested scanners

The parser has no scanner-specific code: it reads the SARIF standard and tolerates the ways
tools fill it in differently. The only tool-specific part is reading package names from
messages, to merge duplicates. The test fixtures follow each tool's real output structure,
taken from its source code or documentation; they are written by hand, not captured from
real scans, and contain no real code or secrets.

| Scanner | Category | What its SARIF looks like |
|---|---|---|
| Semgrep | Code (SAST) | Severity only as `level`. CWE inside free-text tags (`CWE-89: ...`). |
| CodeQL | Code (SAST) | Numeric `security-severity`. CWE as `external/cwe/cwe-089`. Results may reference rules by index only. |
| Checkmarx One | Code and dependencies | `security-severity` in coarse steps (9.0, 7.0, 4.0 ...). Rule ids like `SQL Injection - <queryId> (sast)`. **No CWE ids.** Packages as `Maven-<group>:<artifact>-<version>`. |
| Trivy | Dependencies (SCA) | Rule id is the CVE. Score as a string. Location is the manifest, not a code line. |
| Grype | Dependencies (SCA) | Rule id is `<vulnerability>-<package>`; a GHSA id for Java unless run with `--by-cve`. Java packages named without their group. Line 1 for every dependency. |
| OSV-Scanner | Dependencies (SCA) | Rule id is the CVE (or another advisory id), aliases in `deprecatedIds`. Location is an absolute `file://` URI with no line. Package and version only in the message. |
| Checkov | Infrastructure as code | Failed checks as `error`. Skipped checks included with a `suppressions` entry. Paths are percent-encoded. |
| Gitleaks | Secrets | **No level and no score**, so fix-first ranks by credential type. The secret itself is in `region.snippet.text`. |

## How severity is normalized

| Source | Mapping |
|---|---|
| `security-severity` score (preferred) | ≥ 9.0 critical, ≥ 7.0 high, ≥ 4.0 medium, ≥ 0.1 low, else info. Same thresholds as GitHub code scanning. |
| SARIF `level` (fallback) | `error` → high, `warning` → medium, `note` → low, `none` → info |
| Neither present, secret scanner | Cloud provider keys, private keys and GitHub/GitLab tokens → critical; any other secret → high. See below. |
| Neither present, anything else | SARIF default level `warning` → medium |

A score on the result overrides a score on the rule. Scores outside 0.0 - 10.0 are ignored.

**Leaked secrets.** Secret scanners such as Gitleaks write no level and no score, so the SARIF
default would rank every leaked credential as medium. fix-first fills in the severity, but only
when the scanner gave none, and only for findings from a known secret scanner (Gitleaks,
TruffleHog, detect-secrets, ggshield) or a rule tagged `secret`. The credential type is read
from the rule id. This is a heuristic, and it errs on the side of urgency: these scanners do
not check whether a secret is still valid, so a revoked key ranks the same as a live one.

## Security considerations

Scanner output is treated as untrusted input, because it often comes from CI jobs that
build third-party code:

- Input size and JSON nesting depth are capped, to avoid resource exhaustion.
- A `--baseline` file decides what counts as new, so take it from a place the change being
  checked cannot write to, such as an artifact of the main branch, not a file in the branch.
- Malformed input fails with a clear error and a non-zero exit code, never a partial report.
  That includes a file that is valid JSON but malformed inside (a run or result that is not
  an object, `results` that is not an array): read as "no findings", it would make a scan
  look clean. One bad file stops the whole run, so a scanner's results are never left out.
  With `--output`, the report is written to a temporary file next to it and only then moved
  into place in one step, so a run that fails, while reading the input or while writing,
  leaves the previous report in place, whole.
- Every printed field (message, rule id, tool name, path) is stripped of control characters
  and Unicode format characters, so a crafted finding cannot inject terminal escape sequences,
  fake report lines, or bidirectional "Trojan Source" overrides. The Markdown report also puts
  each such value in a code span, so that a message cannot add a link, an image or a mention
  to the page it is shown on. JSON and SARIF output keep
  the values as the scanners gave them, escaped as JSON requires: they are data, and the
  program that displays them decides how.
- KEV and EPSS files are treated the same way: size-capped, and for gzipped EPSS files the
  decompressed size is capped too, so a small file cannot expand into gigabytes (a
  "decompression bomb"). Rows with malformed CVE ids or out-of-range scores are skipped.
- Code snippets are never read. Secret scanners such as Gitleaks put the secret itself in the
  snippet, and a prioritization report has no reason to repeat it. A test enforces this.
- A suppression only hides a finding when it is accepted. Suppressions that are under review
  or rejected leave the finding visible, as the SARIF specification intends.
- CI runs with read-only permissions, pins every action to a commit SHA, and does not
  persist the checkout token. Dependabot keeps dependencies and pins current.
- Maven itself is pinned by SHA-256 through the Maven wrapper. The Java dependencies are
  pinned by version only: Maven has no built-in way to pin each one by hash. Maven Central
  never lets a published version change, but a new malicious version could still arrive
  through a Dependabot pull request, so those are reviewed before merging.
- Releases are built only from `main`, from a clean dependency download, by
  [`release.yml`](.github/workflows/release.yml). Each jar has a signed build provenance
  attestation (see [Downloading a release](#downloading-a-release)), which the GitHub Action
  checks before running it.
- Network access, for a security review: the jar itself connects to nothing. The wrapper
  scripts download two files, the KEV catalog from `www.cisa.gov` and the EPSS scores from
  `epss.empiricalsecurity.com`, and both can point at an internal mirror. The GitHub Action
  also downloads the release jar from `github.com` and checks its attestation with the
  GitHub API. Scanner output never leaves the machine.
- The repository uses SHA-1 object ids. GitHub's SHA-256 repositories are still in preview;
  Git's hardened SHA-1 detects known collision attacks such as SHAttered.

## License

[MIT](LICENSE)
