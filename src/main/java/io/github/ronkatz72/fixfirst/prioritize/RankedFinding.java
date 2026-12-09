package io.github.ronkatz72.fixfirst.prioritize;

import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;

import java.util.List;
import java.util.Objects;

/**
 * A finding together with what we know about its real-world exploitation, and the priority
 * that results from it.
 *
 * @param finding  the finding as the scanner reported it
 * @param priority what to fix first: the scanner's severity, raised (never lowered) by
 *                 exploitation data
 * @param kev      the CISA KEV entry for one of the finding's CVEs, or null
 * @param epssCve  the CVE whose EPSS score is shown (the highest one), or null
 * @param epss     that CVE's EPSS score, or null
 * @param epssPercentile that CVE's EPSS percentile (share of CVEs with the same or a lower
 *                 score), or null
 * @param reasons  human readable explanations of why the priority differs from the severity
 */
public record RankedFinding(
        Finding finding,
        Severity priority,
        KevCatalog.Entry kev,
        String epssCve,
        Double epss,
        Double epssPercentile,
        List<String> reasons) {

    public RankedFinding {
        Objects.requireNonNull(finding, "finding");
        Objects.requireNonNull(priority, "priority");
        requireProbability(epss, "epss");
        requireProbability(epssPercentile, "epssPercentile");
        reasons = List.copyOf(Objects.requireNonNullElse(reasons, List.of()));
    }

    /** Null or a number from 0 to 1. NaN fails both comparisons and is rejected. */
    private static void requireProbability(Double value, String name) {
        if (value != null && !(value >= 0.0 && value <= 1.0)) {
            throw new IllegalArgumentException(name + " must be between 0 and 1, was " + value);
        }
    }

    public boolean inKev() {
        return kev != null;
    }

    /** True when exploitation data changed the priority. */
    public boolean raised() {
        return priority != finding.severity();
    }
}
