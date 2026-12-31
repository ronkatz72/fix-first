# Downloading a release

Each [release](https://github.com/ronkatz72/fix-first/releases) has the runnable jar and its
SHA-256. To check that a jar was built by this repository's release workflow, from `main`,
and not changed since (needs the [GitHub CLI](https://cli.github.com/)):

```
gh attestation verify fix-first-0.11.0.jar --repo ronkatz72/fix-first --signer-workflow ronkatz72/fix-first/.github/workflows/release.yml
```

One line, so it works the same in bash and PowerShell.

The attestation is signed with Sigstore and records the commit and the workflow run that
built the jar. With the jar downloaded, set `FIX_FIRST_JAR` to its path to use the wrapper
scripts in [Command line](cli.md#building-and-running) without building.

The build is reproducible: every file in the jar carries a fixed time set
in `pom.xml` instead of the build time, so building a release's tag gives the same bytes. You
can rebuild a release yourself and compare, without trusting GitHub at all:

```bash
git clone -c core.autocrlf=false https://github.com/ronkatz72/fix-first.git && cd fix-first
git checkout v0.11.0
./mvnw package -DskipTests
sha256sum target/fix-first.jar        # the same as in the release's SHA256SUMS
```
```powershell
git clone -c core.autocrlf=false https://github.com/ronkatz72/fix-first.git; cd fix-first
git checkout v0.11.0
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
[Action check](../.github/workflows/action-check.yml) workflow rebuilds the current release from
its tag every week, on Linux, Windows and macOS, and compares it with SHA256SUMS.
