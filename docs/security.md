# Security considerations

Scanner output is treated as untrusted input, because it often comes from CI jobs that
build third-party code:

- Input size and JSON nesting depth are capped, to avoid resource exhaustion.
- A `--baseline` file decides what counts as new, so take it from a place the change being
  checked cannot write to, such as an artifact of the main branch, not a file in the branch.
- An `--exceptions` file decides which findings do not count for `--fail-on`, so take it from
  the base branch for the check that gates a merge: a change can otherwise accept its own
  findings. See [exceptions](exceptions.md#keeping-the-file-safe).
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
  [`release.yml`](../.github/workflows/release.yml). Each jar has a signed build provenance
  attestation (see [Downloading a release](releases.md#downloading-a-release)), which the GitHub Action
  checks before running it.
- Network access, for a security review: the jar itself connects to nothing. The wrapper
  scripts download two files, the KEV catalog from `www.cisa.gov` and the EPSS scores from
  `epss.empiricalsecurity.com`, and both can point at an internal mirror. The GitHub Action
  also downloads the release jar from `github.com` and checks its attestation with the
  GitHub API. Scanner output never leaves the machine.
- The repository uses SHA-1 object ids. GitHub's SHA-256 repositories are still in preview;
  Git's hardened SHA-1 detects known collision attacks such as SHAttered.
