# Demo on real scanner output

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
