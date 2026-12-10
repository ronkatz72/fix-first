package io.github.ronkatz72.fixfirst.dedupe;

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
            Pattern.compile("Package '([^']+)@([^'@]+)' is vulnerable"));

    /** The package named in a scanner message, if it is in one of the known formats. */
    public static Optional<PackageRef> fromMessage(String message) {
        if (message == null) {
            return Optional.empty();
        }
        for (Pattern format : FORMATS) {
            Matcher m = format.matcher(message);
            if (m.find()) {
                return Optional.of(new PackageRef(m.group(1), m.group(2)));
            }
        }
        return Optional.empty();
    }
}
