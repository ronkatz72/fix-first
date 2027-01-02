# Exceptions

New in 0.12.0. An exception accepts a finding until a date, with a reason and the name of
whoever approved it. The finding stays in the report and keeps its rank, but it no longer counts
for `--fail-on`, `--fail-on-new` and `--fail-on-raised`. When the date has passed it counts again.

The file is JSON, and it is meant to be kept in the repository next to the code, so a change to
it is reviewed like any other change:

```json
{
  "exceptions": [
    {
      "cve": "CVE-2021-44228",
      "package": "org.apache.logging.log4j:log4j-core",
      "reason": "The vulnerable lookup is disabled in our configuration.",
      "approvedBy": "A. Name",
      "expires": "2027-03-31",
      "ticket": "SEC-123"
    },
    {
      "rule": "java.lang.security.audit.sqli",
      "path": "src/main/java/Login.java",
      "reason": "The input is checked by the caller.",
      "approvedBy": "A. Name",
      "expires": "2027-01-31"
    }
  ]
}
```

```bash
fix-first --run-date 2027-01-15 --exceptions exceptions.json --fail-on high semgrep.sarif trivy.sarif
```

`--run-date` is required with `--exceptions`. fix-first does not read the clock, so the day a
run is judged on is the one it is given: the same inputs give the same report whenever they are
run. With a time, such as `2027-01-15T03:00:00Z`, the UTC day of that time is used.

## The file

The root is an object with one key, `exceptions`, a list of entries. Every value is a string.
A key that is not listed here, a key given twice, an empty value or a missing required one
stops the run with exit code 3, and the message names each entry that is wrong (the first 10,
then how many more). A mistake does not turn into an exception that silently accepts nothing.
The file is UTF-8, at most 1 MiB and 5000 entries. A value is empty when it has nothing to see: only
white space, no-break spaces, or invisible characters such as a zero width space, a direction mark
or a blank filler.

| Key | | |
|---|---|---|
| `reason` | required | Why the finding is accepted. |
| `approvedBy` | required | Who approved it. This is text: fix-first does not check it. |
| `expires` | required | The last day the exception applies, as `YYYY-MM-DD`, a real date. |
| `ticket` | optional | A reference, such as an issue key. |

An entry says which findings it is about with one of these:

| Selector | Matches |
|---|---|
| `fingerprint` | The finding with this `fixFirst/v2` fingerprint, 64 lower case hexadecimal characters, as the [JSON report](json-format.md#json) shows it. For a code finding the value comes from the tool, the rule, the file and the message, not from the line, and it tells apart identical findings in a file by their order. So it survives a move of the line and ends if the message or the file changes. For a dependency finding it comes from the CVEs, the package, the version and the file name of the manifest, so the same dependency in two modules with manifests of the same name has the same value. |
| `cve` and `package` | A finding about this CVE in this package. `package` is the name the scanner gives, such as `org.example:lib`, or `*` for every package. `version` can be added to name one version, and is not allowed with `*`. Even with `*`, only a dependency finding matches: a code finding that mentions the CVE in its message does not. |
| `rule` and `path` | A finding of this rule in this file. `path` is the file written with `/`, without a leading `./` or `/` and without `file:`, such as `src/main/java/Login.java`. It accepts every finding of that rule in that file, also one that appears there later. |

An entry has to say which finding it is about: `cve` needs `package` and the other way round,
`version` needs `package`, and `rule` needs `path` and the other way round. When an entry gives
more than one selector, a finding has to match all of them.

Package names are compared as they are written. The one exception is a Maven name: an entry
with a group (`org.example:lib`) also matches a finding from a scanner that reports the package
without its group, as Grype does. An entry without a group matches only a finding that has none,
so `lib` does not accept the library of that name from every group.

A finding can have more than one CVE, when one advisory covers several. An entry for one CVE
accepts such a finding only if every one of its CVEs has an entry of its own that applies too.
Approving one CVE does not approve the others, and if one of them has an exception that has
expired, the finding counts again. When several tools reported the issue, the CVEs of all their
reports count, so a tool that names only the approved one does not make the exception accept the
others. A `fingerprint`, or a `rule` and `path`, approves every CVE of the report it names.

When two tools reported the same issue and fix-first merged them, an entry matches if it
matches any of the reports, so adding a scanner does not end an acceptance. That holds for a
fingerprint too: one written down before the other scanner was added still accepts the merged
finding. There is one limit: an entry that matches only a report that is less severe than the
finding shown does not accept it. An exception for a low report from one tool cannot accept the
same issue once another tool reports it as critical. Decide again for the finding as it is now.

The file is read whole before anything is ranked, and it is limited to 1 MiB, 5,000 entries,
1,000 characters in a value and a nesting depth of 8.

## The day it expires

An exception applies through the day in `expires` and no longer on the day after. With
`"expires": "2027-01-31"` and `--run-date 2027-01-31` the finding is accepted, and with
`--run-date 2027-02-01` it counts again.

When more than one entry matches a finding, one that applies is used before one that has
expired, and of two that apply, the one that expires last.

The run also says how many exceptions end soon, on standard error:
`note: 2 exceptions expire within 14 days, the first on 2027-01-10`. It counts every entry that
still applies and ends within 14 days of `--run-date`, whether or not it matches a finding. Choose
another number of days with `--exceptions-soon DAYS` (0 to 3650). Only this note uses it: the
report does not change, and an exception that has not ended counts as accepted however close the
date is.

## What accepting does

- The failure options leave the finding out. Its priority and its place in the ranking do not
  change, and it stays in every report.
- A finding whose exception has expired counts again. Standard error says how many, as a
  warning.
- An entry that names a finding but cannot accept it is reported as a warning: the finding has
  another CVE without an exception, or another tool reports the same issue as more severe. The
  finding counts until the entry is changed or another one is added.
- An entry that matches no finding is stale: usually the finding was fixed. Standard error and the
  reports list it, with the advice to remove it from the file if the finding is fixed, or to check
  it for a typo. This is a warning only. It does not change the exit code, because a fixed finding
  should not fail a build.
- A finding the scanner itself suppressed is not counted by the failure options either way. An
  exception on it is shown, and nothing more happens.

## In the reports

The text report marks the finding at the start of its first line, `[accepted]` or
`[exception expired]`, and says below it who accepted it, until when and why. The Markdown
report has the same in an indented line under the finding, and a line in the summary with the
counts. Everything that comes from the exceptions file is untrusted text: in Markdown it is in
code spans and is cut at 200 characters, in the text report and in a SARIF message control
characters are removed.

The [JSON report](json-format.md#json) has `summary.exceptions` (`accepted`, `expired`,
`stale`, `partial`), the list `exceptions` with every entry, how many findings it accepts or once
accepted (`matches`) and whether it is `stale` or `partial` (it names a finding but cannot accept it), an
`exception` on every finding (null when none applies), and the SHA-256 of the file in
`inputs.exceptions`. A report made without `--exceptions` has none of these.

In [SARIF](sarif.md) the finding stays an open result. GitHub code scanning does not read the
`suppressions` of a result, so an accepted finding is not closed there, and fix-first does not
hide a finding. The message of the alert says `Accepted by A. Name until 2027-03-31: reason`, and
the same data is in the result's `properties`. To close the alert in code scanning, dismiss it
there.

`fix-first verify` takes `--exceptions FILE` and checks the file against the hash in the report,
as it does for the scanner files. See [Command line](cli.md#checking-files-against-a-report).

## The editor

New in 0.12.0. The jar comes with one page for reading and editing the exceptions file. Write
the page into a folder, then open it from your disk:

```
java -jar fix-first.jar editor exceptions-editor
```

The command writes four files (`index.html`, `core.js`, `app.js` and `style.css`) and prints the
address of `index.html`. The folder must not exist yet, or be empty; nothing is overwritten. Open
the page in Chrome or Edge, where it can write to the file you opened. Other browsers can read and
download; they have not been tried. The command starts no server and opens no browser, and the
page needs no install and makes no network requests. It is not part of the GitHub Action and does
not run in a pipeline.

- Open an exceptions file. Each exception is shown with its state on the day you choose (the
  default is today): valid, expires soon (by default 14 days or fewer left; the number is a field on the page), or expired.
  fix-first itself judges only valid and expired; it counts the ones that end soon in a note
  (`--exceptions-soon`), and the page shows them in the list. A file that
  fix-first would refuse is not opened; the page says why, entry by entry, so that saving can
  never drop an entry it could not read.
- Edit or remove an exception, or add one by hand. The reason, the approver and the date are marked
  as required, and so is one way to find the finding. The form checks the same rules as
  `--exceptions`: a CVE needs a package, a rule needs a path, the date must be a real day, and
  every text is a string.
- Open a JSON report of fix-first to add an exception from one of its findings. The selectors are
  filled in (a CVE in a package, a fingerprint, or a rule in a file) and you write the reason, the
  approver and the date.
- Save. In Chrome and Edge the page writes to the file you opened; in other browsers it downloads
  the file. The file is written as JSON with two-space indentation and a fixed key order. If the
  file changed on disk after you opened it, the page writes nothing and says so, so that a change
  made in the meantime is not lost: download your version, and open the file again. The page
  writes only a file that fix-first would accept, so a list over the limits is not saved.
- A file that is not UTF-8 is not opened: the page does not replace the bytes it cannot read.

Everything that comes from a file is shown as text, never as HTML, and an entry with invisible or
direction-changing characters is marked, in the list, in the form and in the findings of a report.
Each value is shown apart from the text around it, so that a direction mark in a value cannot
reorder what is next to it. The page does not tell you which exceptions match no
finding; `fix-first` prints that as a warning when it runs.

The page is checked by `node --test tools/exceptions-editor/core.test.js`, which also fails if the
page starts to build HTML from text or to use the network.

### How the file reaches a pipeline

fix-first reads the file from the disk of the machine it runs on, and the editor only changes a
file on your disk. So the file reaches a pipeline like any other file, through your repository.

1. Open `exceptions.json` from your checkout in the editor, make the change and save.
2. Commit it and open a pull request, as for code. The review of that change is what stands behind
   an exception (see "Keeping the file safe" below).
3. The pipeline checks out the repository and gives the path to fix-first, as in "In the GitHub
   Action" below: `args: --exceptions exceptions.json`, with `run-date`.

The page cannot send the file anywhere, and a running pipeline cannot receive it. If the file is
not in the checkout, for example when it is kept in another repository, check out that repository
in a step of its own and give the path.

## Keeping the file safe

The file decides what does not count, so whoever can change it can make a finding go away. Two
things follow:

- **A pull request can add an exception for its own finding.** If the check reads the file from
  the branch being checked, a change that brings a vulnerability can also bring the line that
  accepts it. Read the file from the base branch, such as `main`, for the check that gates the
  merge, and review changes to it like code: a `CODEOWNERS` entry for the file is one way. The
  same holds for a `--baseline` file (see [Security considerations](security.md)).
- **`approvedBy` is a name, not a signature.** Nothing in fix-first shows that the person wrote
  it or approved anything. The review of the change to the file is what stands behind it. A short
  expiry date makes a wrong acceptance end by itself.

The hash in the report shows which file a report was made with, so a later change to the file can
be seen with `fix-first verify`. It does not stop the change.

## Ranking again on a schedule

In a [scheduled re-rank](rerank.md) the day passed as `--run-date` is the day the scan ran, not
the day of the re-rank. An exception that expires between two scans stays in force until the next
scan, and at most for the age limit of the stored scan (10 days in the example workflow).

## In the GitHub Action

Give the file and the run date to the action. `args` takes the option, and `run-date` is an input
of its own:

```yaml
- uses: ronkatz72/fix-first@<commit SHA>
  with:
    sarif: |
      semgrep.sarif
      trivy.sarif
    run-date: ${{ steps.when.outputs.day }}
    args: --exceptions exceptions.json --fail-on high
```

A path in `args` cannot contain spaces. Without `run-date` the run stops with a usage error.
