package io.github.ronkatz72.fixfirst.prioritize;

import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.TreeSet;

/**
 * Decides what to fix first.
 *
 * <p>A scanner's severity says how bad a vulnerability would be if exploited. It says nothing
 * about whether anyone is exploiting it. Many CVSS 9.8 vulnerabilities are never exploited,
 * while some 7.5s are used in ransomware campaigns. Two public data sources close that gap:
 * <ul>
 *   <li><b>CISA KEV</b>: evidence that the CVE is exploited in the wild. Such a finding gets
 *       priority {@link Severity#CRITICAL}, whatever its severity.</li>
 *   <li><b>EPSS</b>: the probability of exploitation in the next 30 days. At or above the
 *       threshold (default 0.1, a 10% chance), the priority is raised one level.</li>
 * </ul>
 * Exploitation data only ever raises a priority. A low EPSS score does not lower one: EPSS
 * predicts exploitation of the CVE in general, not in this application, and a missing or low
 * score is not evidence of safety.
 *
 * <p>Findings without a CVE (code issues, secrets, misconfigurations) keep their severity.
 *
 * <p>Order: priority; then KEV entries first, those used in ransomware before others; then
 * higher EPSS; then the scanner's numeric score; then location, so output is stable.
 * KEV comes before EPSS because it is evidence (exploitation has been observed), while EPSS
 * is a prediction. A KEV finding with EPSS 0.996 therefore precedes a non-KEV one with 0.999.
 */
public final class Prioritizer {

    public static final double DEFAULT_EPSS_THRESHOLD = 0.1;

    public static final Comparator<RankedFinding> ORDER = Comparator
            .comparing(RankedFinding::priority)
            .thenComparing(RankedFinding::inKev, Comparator.reverseOrder())
            .thenComparing((RankedFinding r) -> r.inKev() && r.kev().ransomware(), Comparator.reverseOrder())
            .thenComparing(r -> r.epss() == null ? -1.0 : r.epss(), Comparator.reverseOrder())
            .thenComparing(r -> r.finding().securityScore().orElse(-1.0), Comparator.reverseOrder())
            .thenComparing(r -> r.finding().location().uri())
            .thenComparingInt(r -> r.finding().location().startLine())
            .thenComparing(r -> r.finding().tool())
            .thenComparing(r -> r.finding().ruleId());

    private final KevCatalog kev;
    private final EpssScores epss;
    private final double epssThreshold;

    public Prioritizer(KevCatalog kev, EpssScores epss, double epssThreshold) {
        if (!(epssThreshold >= 0.0 && epssThreshold <= 1.0)) {
            throw new IllegalArgumentException("EPSS threshold must be between 0 and 1, was " + epssThreshold);
        }
        this.kev = Objects.requireNonNull(kev, "kev");
        this.epss = Objects.requireNonNull(epss, "epss");
        this.epssThreshold = epssThreshold;
    }

    /** Ranks findings without exploitation data: priority equals severity. */
    public static Prioritizer withoutIntel() {
        return new Prioritizer(KevCatalog.empty(), EpssScores.empty(), DEFAULT_EPSS_THRESHOLD);
    }

    /**
     * Ranks the findings, most urgent first.
     */
    public List<RankedFinding> rank(List<Finding> findings) {
        List<RankedFinding> ranked = new ArrayList<>(findings.size());
        for (Finding finding : findings) {
            ranked.add(rank(finding));
        }
        ranked.sort(ORDER);
        return ranked;
    }

    RankedFinding rank(Finding finding) {
        // A finding can carry several CVEs (a library with multiple advisories, or a message
        // that mentions related CVEs). Use the most severe evidence among them. TreeSet keeps
        // the choice deterministic.
        KevCatalog.Entry kevEntry = null;
        String epssCve = null;
        Double maxEpss = null;
        Double percentile = null;
        for (String cve : new TreeSet<>(finding.cves())) {
            KevCatalog.Entry entry = kev.lookup(cve).orElse(null);
            if (entry != null && (kevEntry == null || (entry.ransomware() && !kevEntry.ransomware()))) {
                kevEntry = entry;
            }
            EpssScores.Score score = epss.lookup(cve).orElse(null);
            if (score != null && (maxEpss == null || score.epss() > maxEpss)) {
                maxEpss = score.epss();
                percentile = score.percentile();
                epssCve = cve;
            }
        }

        Severity priority = finding.severity();
        List<String> reasons = new ArrayList<>();
        if (kevEntry != null) {
            priority = Severity.CRITICAL;
            StringBuilder reason = new StringBuilder("in CISA KEV");
            if (finding.cves().size() > 1) {
                reason.append(" (").append(kevEntry.cve()).append(')');
            }
            if (kevEntry.dateAdded() != null) {
                reason.append(" since ").append(kevEntry.dateAdded());
            }
            if (kevEntry.ransomware()) {
                reason.append(", used in ransomware campaigns");
            }
            reasons.add(reason.toString());
        } else if (maxEpss != null && maxEpss >= epssThreshold && finding.severity() != Severity.CRITICAL) {
            // Only a reason when it changes something. For a finding that is already critical
            // the score still orders it among other criticals and is shown, but is not a "why".
            priority = raise(finding.severity());
            reasons.add(String.format(Locale.ROOT, "EPSS %s is at or above the %s threshold",
                    EpssScores.format(maxEpss), BigDecimal.valueOf(epssThreshold).stripTrailingZeros().toPlainString()));
        }

        return new RankedFinding(finding, priority, kevEntry, epssCve, maxEpss, percentile, reasons);
    }

    /** One level more urgent; CRITICAL stays CRITICAL. */
    static Severity raise(Severity severity) {
        return severity == Severity.CRITICAL ? Severity.CRITICAL : Severity.values()[severity.ordinal() - 1];
    }
}
