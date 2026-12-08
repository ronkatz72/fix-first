# fix-first

[![CI](https://github.com/ronkatz72/fix-first/actions/workflows/ci.yml/badge.svg)](https://github.com/ronkatz72/fix-first/actions/workflows/ci.yml)

**Prioritize security findings from SARIF scanners using EPSS and CISA KEV.**

Security teams run several scanners: one for code, one for dependencies, one for secrets.
Each produces its own list, in its own format, with its own idea of severity. The result is
hundreds of findings and no clear answer to the only question that matters on Monday
morning: *what do we fix first?*

`fix-first` reads the standard output format most scanners share
([SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)),
normalizes the findings into one list, and ranks them.

## Status

Early development. What works today:

- [x] Read SARIF from any scanner (tested with Semgrep, Trivy and CodeQL style output)
- [x] Normalize severity across tools (SARIF `level` and the numeric `security-severity` score)
- [x] Extract CWE and CVE identifiers from rule ids, tags and messages
- [x] Merge several scans into one ranked list
- [ ] Detect the same issue reported by more than one tool
- [ ] Rank by real-world exploit likelihood ([EPSS](https://www.first.org/epss/))
- [ ] Flag vulnerabilities known to be exploited ([CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog))
- [ ] Markdown and HTML reports
- [ ] End-to-end demo in CI against a deliberately vulnerable application

## Usage

Requires Java 21.

```bash
mvn verify
java -jar target/fix-first.jar semgrep.sarif trivy.sarif
```

Example output:

```
5 findings: 2 critical, 1 high, 2 medium, 0 low, 0 info

  1. CRITICAL 10.0  [Trivy] CVE-2021-44228
     pom.xml:1
     CVE-2021-44228
     Package: org.apache.logging.log4j:log4j-core Installed Version: 2.14.1 ...
  2. CRITICAL  9.8  [Trivy] CVE-2022-42889
     ...
  3. HIGH        -  [Semgrep OSS] java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli
     src/main/java/com/example/UserDao.java:42
     CWE-89
     Detected a formatted string in a SQL statement. This could lead to SQL injection.
```

## How severity is normalized

| Source | Mapping |
|---|---|
| `security-severity` score (preferred) | ≥ 9.0 critical, ≥ 7.0 high, ≥ 4.0 medium, ≥ 0.1 low, else info. Same thresholds as GitHub code scanning. |
| SARIF `level` (fallback) | `error` → high, `warning` → medium, `note` → low, `none` → info |
| Neither present | SARIF default level `warning` → medium |

A score on the result overrides a score on the rule. Scores outside 0.0 - 10.0 are ignored.

## Security considerations

Scanner output is treated as untrusted input, because it often comes from CI jobs that
build third-party code:

- Input size and JSON nesting depth are capped, to avoid resource exhaustion.
- Malformed input fails with a clear error and a non-zero exit code, never a partial report.
- Messages are stripped of control characters before printing, so a crafted finding cannot
  inject terminal escape sequences into the report.
- CI runs with read-only permissions, pins every action to a commit SHA, and does not
  persist the checkout token. Dependabot keeps dependencies and pins current.
- The repository uses SHA-1 object ids. GitHub's SHA-256 repositories are still in preview;
  Git's hardened SHA-1 detects known collision attacks such as SHAttered.

## License

[MIT](LICENSE)
