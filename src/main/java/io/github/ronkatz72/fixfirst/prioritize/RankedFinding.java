package io.github.ronkatz72.fixfirst.prioritize;

import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;

import java.util.ArrayList;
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
 * @param duplicates the same issue as reported by other tools, merged into this finding; empty
 *                 when only one tool reported it
 */
public record RankedFinding(
        Finding finding,
        Severity priority,
        KevCatalog.Entry kev,
        String epssCve,
        Double epss,
        Double epssPercentile,
        List<String> reasons,
        List<Finding> duplicates) {

    /** A finding reported by one tool only. */
    public RankedFinding(Finding finding, Severity priority, KevCatalog.Entry kev, String epssCve,
                         Double epss, Double epssPercentile, List<String> reasons) {
        this(finding, priority, kev, epssCve, epss, epssPercentile, reasons, List.of());
    }

    public RankedFinding {
        Objects.requireNonNull(finding, "finding");
        Objects.requireNonNull(priority, "priority");
        requireProbability(epss, "epss");
        requireProbability(epssPercentile, "epssPercentile");
        reasons = List.copyOf(Objects.requireNonNullElse(reasons, List.of()));
        duplicates = List.copyOf(Objects.requireNonNullElse(duplicates, List.of()));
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

    /** The tools that reported this issue: this finding's tool first, then the duplicates'. */
    public List<String> tools() {
        List<String> tools = new ArrayList<>();
        tools.add(finding.tool());
        for (Finding d : duplicates) {
            if (!tools.contains(d.tool())) {
                tools.add(d.tool());
            }
        }
        return tools;
    }

    /** True when exploitation data changed the priority. */
    public boolean raised() {
        return priority != finding.severity();
    }
}
