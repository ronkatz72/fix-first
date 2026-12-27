# How findings are labeled, merged and scored

How fix-first decides the priority of a finding is in the [README](../README.md#how-priority-is-decided). This page covers the rest: OWASP categories, merging duplicates, the scanners it was tested with, and how severity is read.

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
  [`owasp-top10-mapping.sh`](../.github/scripts/owasp-top10-mapping.sh) regenerates the data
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

## What "no findings" can mean

A scanner that finds nothing writes a SARIF file without results, and fix-first reads the same
empty file whether the scan covered the whole project or none of it. The pilot of a Python project
was this case: the dependency scanner found no file it could read, and the report said 0 findings.
fix-first therefore reports what each scanner run says about itself (the `coverage` part, see
[JSON](json-format.md#json)) and gives every run a status from its own words:

| Status | The run says |
|---|---|
| `failed` | its execution did not succeed, or it lists an error notification |
| `completed` | its execution succeeded and it lists no error notification |
| `unknown` | nothing about its execution (Trivy writes no `invocations`, so it is always `unknown`) |

The status is the scanner's own statement. `completed` does not say that the whole project was
covered, and `unknown` is not a failure: nothing is assumed when the SARIF is silent, and the
exit code does not depend on the status. When a report has no findings, it says that this is not
proof of a clean project, and names the scanners that did not say that they completed.

What the SARIF cannot tell is whether a scanner that finished found files of the kind it knows.
Whether it says so depends on the scanner, and Trivy's SARIF does not. That is checked in the
workflow, for example by counting the packages that went into the scan and failing when the count
is zero for a project that has a dependency file.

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
