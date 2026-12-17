package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;

import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The library and version a dependency finding is about.
 *
 * <p>SARIF has no standard field for this, so it is read from the finding's message, in the
 * formats of the scanners we know. A finding whose package cannot be read is never merged with
 * another: two reports of the same CVE in different libraries (Jackson 2 and Jackson 3, say) are
 * two upgrades to make, not one.
 */
public record PackageRef(String name, String version) {

    private static final List<Pattern> FORMATS = List.of(
            // Trivy: "Package: org.example:lib\nInstalled Version: 1.2.3\n..."
            Pattern.compile("Package:\\s*(\\S+)\\s+Installed Version:\\s*(\\S+)"),
            // OSV-Scanner: "Package 'org.example:lib@1.2.3' is vulnerable to ...". The version
            // follows the last '@', so npm scopes such as '@scope/lib@1.2.3' keep their name.
            Pattern.compile("Package '([^']+)@([^'@]+)' is vulnerable"),
            // Grype: "A High vulnerability in java-archive package: lib, version 1.2.3 was found
            // at: /pom.xml". For Java the name is the artifact id only, without the group.
            Pattern.compile("vulnerability in \\S+ package: ([^,\\s]+), version (\\S+) was found"),
            // Checkmarx One SCA: "Maven-org.example:lib-1.2.3 (CVE-2024-1234)": package manager,
            // name and version joined by dashes. The version starts at the first dash followed
            // by a digit, so "guava-33.7.2-jre" reads as guava 33.7.2-jre. A name with such a
            // dash in it (utf-8-validate) is misread, and then simply matches nothing.
            Pattern.compile("^[A-Za-z]+-(.+?)-(\\d[^\\s()]*)\\s+\\((?:CVE|GHSA|Cx)[^)]*\\)\\s*$"));

    /** Advisories that may have no CVE: GitHub's, and Checkmarx's own. */
    private static final Pattern ADVISORY_RULE = Pattern.compile("(?:GHSA-|Cx[0-9a-f]{8}-).*");

    /**
     * The package of a dependency finding, empty for anything else. A message alone is not
     * enough: a code scanner can copy text from the scanned code into its message, so the
     * finding must also name an advisory, by CVE or by rule id.
     */
    public static Optional<PackageRef> of(Finding f) {
        if (f.cves().isEmpty() && !ADVISORY_RULE.matcher(f.ruleId()).matches()) {
            return Optional.empty();
        }
        return fromMessage(f.message());
    }

    /** The package named in a scanner message, if it is in one of the known formats. */
    public static Optional<PackageRef> fromMessage(String message) {
        if (message == null) {
            return Optional.empty();
        }
        for (Pattern format : FORMATS) {
            Matcher m = format.matcher(message.strip());
            if (m.find()) {
                return Optional.of(new PackageRef(m.group(1), m.group(2)));
            }
        }
        return Optional.empty();
    }

    /**
     * The name without a Maven group: {@code xstream} for {@code com.thoughtworks.xstream:xstream}.
     */
    public String artifact() {
        return name.substring(name.lastIndexOf(':') + 1);
    }

    /**
     * Same version, and the same name, or the same artifact when only one of the two names has
     * a Maven group (Grype reports Java packages without it). Two names that both carry a
     * group must match in full: {@code com.fasterxml.jackson.core:jackson-databind} and
     * {@code tools.jackson.core:jackson-databind} are different libraries.
     */
    public boolean sameAs(PackageRef other) {
        if (!version.equals(other.version)) {
            return false;
        }
        if (name.equals(other.name)) {
            return true;
        }
        boolean grouped = name.contains(":");
        boolean otherGrouped = other.name.contains(":");
        return grouped != otherGrouped && artifact().equals(other.artifact());
    }
}
