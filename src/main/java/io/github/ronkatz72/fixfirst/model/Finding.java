package io.github.ronkatz72.fixfirst.model;

import java.util.Objects;
import java.util.OptionalDouble;
import java.util.Set;

/**
 * One security finding, normalized from a single SARIF result.
 *
 * @param tool             name of the scanner that reported it, for example "Semgrep" or "Trivy"
 * @param ruleId           the scanner's rule identifier
 * @param severity         normalized severity
 * @param securitySeverity the numeric security-severity score (0.0 - 10.0), or {@code null} when the
 *                         scanner did not provide one. Use {@link #securityScore()} for an optional view.
 * @param message          human readable description
 * @param location         where it was found
 * @param cwes             CWE identifiers, normalized as "CWE-89"
 * @param cves             CVE identifiers, normalized as "CVE-2021-44228"
 * @param suppressed       true when the scanner reports the finding as suppressed (for example an
 *                         inline ignore comment or a baseline exception), see SARIF {@code suppressions}
 * @param scannerFingerprint the scanner's own identity for the finding that does not depend on its
 *                         line number, such as CodeQL's {@code primaryLocationLineHash}, or
 *                         {@code null} when it gave none. Used by {@code fixFirst/v2}.
 * @param ruleDescription  the text of the rule's {@code fullDescription}, or {@code null} when it has
 *                         none or it is long. Grype says there which versions fix a vulnerability. It
 *                         is not part of any fingerprint.
 * @param aliases          other identifiers that the scanner gives for the same vulnerability, such
 *                         as the GHSA id of a CVE, normalized to upper case. They come from what
 *                         names the finding, not from free text. Empty when it gave none. Not part
 *                         of any fingerprint.
 */
public record Finding(
        String tool,
        String ruleId,
        Severity severity,
        Double securitySeverity,
        String message,
        Location location,
        Set<String> cwes,
        Set<String> cves,
        boolean suppressed,
        String scannerFingerprint,
        String ruleDescription,
        Set<String> aliases) {

    /** A finding without aliases. */
    public Finding(String tool, String ruleId, Severity severity, Double securitySeverity, String message,
                   Location location, Set<String> cwes, Set<String> cves, boolean suppressed,
                   String scannerFingerprint, String ruleDescription) {
        this(tool, ruleId, severity, securitySeverity, message, location, cwes, cves, suppressed,
                scannerFingerprint, ruleDescription, null);
    }

    /** A finding without a rule description. */
    public Finding(String tool, String ruleId, Severity severity, Double securitySeverity, String message,
                   Location location, Set<String> cwes, Set<String> cves, boolean suppressed,
                   String scannerFingerprint) {
        this(tool, ruleId, severity, securitySeverity, message, location, cwes, cves, suppressed,
                scannerFingerprint, null);
    }

    /** A finding without a fingerprint of the scanner's own. */
    public Finding(String tool, String ruleId, Severity severity, Double securitySeverity, String message,
                   Location location, Set<String> cwes, Set<String> cves, boolean suppressed) {
        this(tool, ruleId, severity, securitySeverity, message, location, cwes, cves, suppressed, null, null);
    }

    public Finding {
        tool = Objects.requireNonNullElse(tool, "unknown");
        ruleId = Objects.requireNonNullElse(ruleId, "unknown");
        Objects.requireNonNull(severity, "severity");
        if (securitySeverity != null && !isValidScore(securitySeverity)) {
            throw new IllegalArgumentException(
                    "securitySeverity must be between 0.0 and 10.0, was " + securitySeverity);
        }
        message = Objects.requireNonNullElse(message, "");
        location = Objects.requireNonNullElse(location, Location.UNKNOWN);
        cwes = Set.copyOf(Objects.requireNonNullElse(cwes, Set.of()));
        cves = Set.copyOf(Objects.requireNonNullElse(cves, Set.of()));
        aliases = Set.copyOf(Objects.requireNonNullElse(aliases, Set.of()));
    }

    /**
     * The security-severity score, if present.
     */
    public OptionalDouble securityScore() {
        return securitySeverity == null ? OptionalDouble.empty() : OptionalDouble.of(securitySeverity);
    }

    /**
     * Scores are CVSS-like: 0.0 to 10.0 inclusive. NaN fails both comparisons and is rejected.
     */
    public static boolean isValidScore(double score) {
        return score >= 0.0 && score <= 10.0;
    }
}
