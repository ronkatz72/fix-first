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
 * @param securitySeverity the numeric security-severity score, if the scanner provided one
 * @param message          human readable description
 * @param location         where it was found
 * @param cwes             CWE identifiers, normalized as "CWE-89"
 * @param cves             CVE identifiers, normalized as "CVE-2021-44228"
 */
public record Finding(
        String tool,
        String ruleId,
        Severity severity,
        OptionalDouble securitySeverity,
        String message,
        Location location,
        Set<String> cwes,
        Set<String> cves) {

    public Finding {
        tool = Objects.requireNonNullElse(tool, "unknown");
        ruleId = Objects.requireNonNullElse(ruleId, "unknown");
        Objects.requireNonNull(severity, "severity");
        securitySeverity = Objects.requireNonNullElse(securitySeverity, OptionalDouble.empty());
        message = Objects.requireNonNullElse(message, "");
        location = Objects.requireNonNullElse(location, Location.UNKNOWN);
        cwes = Set.copyOf(Objects.requireNonNullElse(cwes, Set.of()));
        cves = Set.copyOf(Objects.requireNonNullElse(cves, Set.of()));
    }
}
