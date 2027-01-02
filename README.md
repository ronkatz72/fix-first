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
and how likely it is to be ([EPSS](https://www.first.org/epss/)). It was tested with Semgrep,
CodeQL, Checkmarx One, Trivy, Grype, OSV-Scanner, Checkov and Gitleaks
([details](docs/how-it-works.md#tested-scanners)).

## Why fix-first

Severity alone does not say where to start. A CVSS score of 7.0 or higher covers about a
quarter of all published CVEs, while CISA's KEV catalog has added about 1,100 entries since
mid-2022, out of more than 430,000 CVEs. fix-first reads the SARIF files your scanners write,
merges them into one list and ranks it by KEV listing and EPSS, so the findings that attackers
are already using come first.

KEV gains entries every week, so run fix-first on a schedule. In
[kev-lookback](https://github.com/ronkatz72/kev-lookback), a small analysis of the 1,130 KEV
entries added since June 2022, 53% were added within a month of the CVE's publication. For
those, EPSS had little to say: of the 466 added within a week of publication, only 3 had a score
a week earlier, because the CVE was usually not yet public, and of the 130 added 8 to 30 days
after publication, 10% of those with a score had 0.1 or higher
([write-up](https://www.linkedin.com/pulse/how-much-warning-does-epss-give-before-cve-reaches-kev-ron-katz-xay8e)).
KEV tells you about a CVE only after the listing, so the more often fix-first runs,
the less time a known-exploited vulnerability sits unnoticed in your list.

![How old a CVE was when CISA added it to KEV: 41% within a week, 53% within a month](docs/age_share.png)

fix-first does not know whether a vulnerable component is reachable in your environment, so a
high rank means "most likely to be attacked", not "exposed here".

Vulnerability management platforms, such as the open-source
[DefectDojo](https://github.com/DefectDojo/django-DefectDojo) or commercial ASPM products,
collect findings from many scanners into a central server with a database, users and
workflows. That is the right choice for a security team tracking a whole portfolio over time.
fix-first does one narrower job, in the build, and can complement a platform that keeps the
long-term record:

- It is one command with no infrastructure: a single jar, and a script for each shell that
  fetches the KEV and EPSS data and runs it. There is no server, database or account.
- It runs where the code is built, in a CI job or on a laptop, on the scan results of that
  build, and prints the answer next to the build log.
- It explains its ranking: every change from the scanner's severity comes with a reason, such
  as "in CISA KEV since 2021-12-10, used in ransomware campaigns".
- It is reproducible and offline. The jar makes no network connections, and all inputs,
  including the KEV and EPSS data, are files, so the same inputs give the same ranking, also
  in air-gapped environments.
- It says what a report was made from. The report records the run (date, id and commit), what
  each scanner run says about itself, so that "no findings" can be told from "nothing was
  scanned", and the SHA-256 of every input file. `fix-first verify` checks files against those
  hashes later ([how](docs/cli.md#checking-files-against-a-report)).
- It keeps accepted risk in a file next to the code: an exception has a reason, an approver and
  an end date, and the report shows it ([exceptions](docs/exceptions.md)). `fix-first editor` writes a one-page
  [editor](docs/exceptions.md#the-editor) for the file, which opens from your disk in a browser. An exception accepts
  exactly what it names: one CVE of several, or a less severe report of the same issue, does not
  accept the whole finding.
- It treats scanner output as untrusted ([security](docs/security.md)).

## Quick start: GitHub Action

After your scanners have written their SARIF files, rank them and upload the result to
GitHub code scanning:

```yaml
permissions:
  contents: read
  security-events: write   # to upload to code scanning

steps:
  # ... your scanners, writing semgrep.sarif, trivy.sarif, gitleaks.sarif ...

  - uses: ronkatz72/fix-first@v0.11.0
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

Each issue becomes one code scanning alert, with fix-first's priority as its severity and the
reason in its message, for example *"fix-first: critical (raised from high). In CISA KEV since
2023-03-10. Found by Trivy."* The action downloads the release jar, checks its signed build
attestation and fetches today's KEV and EPSS data. It runs on Linux, Windows and macOS runners.
The start of the report is also shown on the workflow run's page, which needs no code
scanning: useful in a private repository, where code scanning needs a GitHub license. With
`comment: true` it is also posted as one comment on the pull request, updated on every run
([how](docs/github-action.md#comment-on-the-pull-request)).

For production, pin the action to a full commit SHA rather than a tag. This repository's
release tags cannot be moved or deleted, but that is a promise you would be taking on trust.
Each [release](https://github.com/ronkatz72/fix-first/releases) page opens with the `uses:`
line pinned by its commit SHA, ready to copy, and the commands to verify the jar. All inputs
are in [GitHub Action](docs/github-action.md), and the
[live demo repository](https://github.com/ronkatz72/fix-first-vulnerable-demo) shows the
alerts it produces.

## What the report looks like

For four of the test fixtures, shortened (EPSS values illustrative):

```
10 findings: 5 critical, 3 high, 2 medium, 0 low, 0 info
2 known to be exploited (CISA KEV), 0 raised in priority by exploitation data
Exploitation data: CISA KEV 2026.12.08 (2 CVEs), EPSS 2026-12-08 (4 CVEs, threshold 0.1)
Order within each level: known exploited (KEV) first, ransomware-related before others, then higher EPSS, then scanner score.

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

Spring4Shell (CVE-2022-22965) comes before Text4Shell (CVE-2022-42889), although Text4Shell has
the higher CVSS score, because only Spring4Shell is known to be exploited.

## Run it yourself

Download the jar from a [release](https://github.com/ronkatz72/fix-first/releases) and set
`FIX_FIRST_JAR` to its path, or build it with `./mvnw package` (Java 21; the Maven wrapper
downloads Maven). To check that a jar was built by this repository's release workflow, see
[Downloading a release](docs/releases.md). Then run the script for your shell:

```bash
./fix-first.sh semgrep.sarif trivy.sarif gitleaks.sarif        # Linux, macOS, Git Bash, WSL
```
```powershell
.\fix-first.ps1 semgrep.sarif trivy.sarif gitleaks.sarif       # Windows PowerShell or PowerShell 7
```

The scripts download today's CISA KEV catalog and EPSS scores into a cache directory once a
day and pass them to the jar. Every other argument goes through unchanged. The options you
will use most:

| Option | Effect |
|---|---|
| `--format FORMAT` | `text` (default), `markdown`, `json` or `sarif`. See [output formats](docs/output-formats.md). |
| `--output FILE` | Write the report to `FILE` instead of standard output. |
| `--by-package[=N]` | Group dependency findings by package, to show which upgrade to make first. Written with an equals sign: `--by-package=10`. See [grouping by package](docs/packages.md). |
| `--baseline FILE` | Compare with the JSON report of an earlier run, to see what is new or more urgent. See [comparing with a baseline](docs/baseline.md). |
| `--fail-on LEVEL` | Exit with 5 if any finding has a priority of `LEVEL` or above. See [failing a build](docs/github-action.md#failing-a-build). |
| `--exceptions FILE` | Accept findings until a date, with a reason and an approver. They stay in the report and no longer count for `--fail-on`. Needs `--run-date`. See [exceptions](docs/exceptions.md). |
| `--exceptions-soon DAYS` | Say how many exceptions end within `DAYS` days (default 14). See [exceptions](docs/exceptions.md#the-day-it-expires). |
| `--epss-threshold N` | EPSS score from 0 to 1 at which priority is raised. Default 0.1. |

All options, the environment variables, setup on Windows and running the jar without the
scripts: [Command line](docs/cli.md).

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

## Output formats

`--format` chooses who the report is for. All four carry the same ranking.

| Format | For |
|---|---|
| `text` | people (the default) |
| `markdown` | pull request comments, the summary of a workflow run, files in a repository. See [Markdown](docs/output-formats.md#markdown). |
| `json` | scripts and dashboards. Everything the text shows, plus KEV dates, EPSS percentiles and each merged report. See [JSON](docs/json-format.md). |
| `sarif` | GitHub code scanning, IDEs, anything that reads SARIF. See [SARIF](docs/sarif.md). |

The exit codes are in [Output formats](docs/output-formats.md).

## Demo

The [Demo workflow](https://github.com/ronkatz72/fix-first/actions/workflows/demo.yml) runs
five real scanners (Semgrep, Trivy, OSV-Scanner, Grype and Gitleaks) on a pinned commit of
[OWASP WebGoat](https://github.com/WebGoat/WebGoat), a deliberately vulnerable Java
application, and ranks their output with today's KEV and EPSS data. It runs weekly, and each
run's summary page shows the full report. On 10 December 2026 the five scanners made 189
reports of 98 distinct issues. The one issue that attackers are known to exploit, which its
scanner had rated HIGH, came first. More in [Demo](docs/demo.md).

## Documentation

- [Command line](docs/cli.md): options, environment variables, setup on Windows, running the
  jar without the scripts, and `fix-first verify` for checking files against a report's hashes
- [GitHub Action](docs/github-action.md): inputs, and failing a build
- [Comparing with a baseline](docs/baseline.md): what is new or more urgent since the last
  run on main
- [Exceptions](docs/exceptions.md): accept a finding until a date, with a reason and an approver
- [Ranking again on a schedule](docs/rerank.md): re-rank a stored scan every day with today's
  KEV and EPSS data, without scanning again
- [Output formats](docs/output-formats.md), [JSON](docs/json-format.md),
  [Grouping by package](docs/packages.md) and [SARIF](docs/sarif.md)
- [How findings are labeled, merged and scored](docs/how-it-works.md): OWASP categories,
  duplicates, tested scanners, severity
- [Downloading a release](docs/releases.md): verifying the signed build attestation, rebuilding
  the jar
- [Demo](docs/demo.md)
- [Security considerations](docs/security.md)

## Security

Scanner output often comes from CI jobs that build third-party code, so fix-first treats it as
untrusted. Input size and JSON nesting depth are capped, and malformed input stops the run with
an error instead of giving a partial report. Printed values lose their control characters, and
the Markdown report shows scanner text in code spans, so it cannot add links or images. The jar
makes no network connections. Releases are built from `main` and carry a signed build
attestation, which the GitHub Action checks before it runs the jar. The rest is in
[Security considerations](docs/security.md).

## Status

Active development. Planned: HTML reports, and reading formats other than SARIF (starting with
Sonatype Lifecycle, also called Nexus IQ, policy reports).

## License

[MIT](LICENSE)
