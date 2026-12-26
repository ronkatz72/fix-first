# Grouping by package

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

## Fixed versions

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

When a scanner says for every finding of a package that there is no fix, the report shows
`Trivy none reported`, without counts, and leaves out the note about checking a fixed version.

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
