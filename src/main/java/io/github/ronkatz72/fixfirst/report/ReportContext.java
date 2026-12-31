package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.baseline.Baseline;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.RunCoverage;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * What a report needs besides the findings: the options that shape it and the exploitation
 * data the ranking used.
 *
 * @param includeSuppressed also list findings the scanner marked as suppressed
 * @param kev               the KEV catalog used, or null when none was given
 * @param epss              the EPSS scores used, or null when none were given
 * @param baseline          the earlier report to compare with, or null for no comparison
 * @param byPackage         how many packages the text or Markdown report lists in its section that groups
 *                          dependency findings by package: 0 for no section, or at most
 *                          {@link #ALL_PACKAGES}. The JSON report always has all of them.
 * @param run               when the scan ran, which run made it and which commit was scanned, as given
 *                          by whoever runs fix-first, or null when none of it was given
 * @param coverage          what each scanner run says about itself, in the order of the input files
 *                          (empty when no scanner output was read)
 * @param inputs            the SHA-256 of the scanner files and of the KEV, EPSS and exceptions files
 * @param exceptions        what the exceptions file does to the findings, or {@link Exceptions#NONE}
 *                          when none was given
 */
public record ReportContext(boolean includeSuppressed, Kev kev, Epss epss, Baseline baseline, int byPackage,
                            RunInfo run, List<RunCoverage> coverage, Inputs inputs, Exceptions exceptions) {

    /** For {@code byPackage}: every package. */
    public static final int ALL_PACKAGES = Integer.MAX_VALUE;

    public ReportContext {
        if (byPackage < 0) {
            throw new IllegalArgumentException("byPackage must not be negative, was " + byPackage);
        }
        coverage = List.copyOf(Objects.requireNonNull(coverage, "coverage"));
        Objects.requireNonNull(inputs, "inputs");
        Objects.requireNonNull(exceptions, "exceptions");
    }

    /** A run without exceptions. */
    public ReportContext(boolean includeSuppressed, Kev kev, Epss epss, Baseline baseline, int byPackage,
                         RunInfo run, List<RunCoverage> coverage, Inputs inputs) {
        this(includeSuppressed, kev, epss, baseline, byPackage, run, coverage, inputs, Exceptions.NONE);
    }

    /** A run without the hashes of its inputs. */
    public ReportContext(boolean includeSuppressed, Kev kev, Epss epss, Baseline baseline, int byPackage,
                         RunInfo run, List<RunCoverage> coverage) {
        this(includeSuppressed, kev, epss, baseline, byPackage, run, coverage, Inputs.none());
    }

    /** A run without what the scanners say about their own runs. */
    public ReportContext(boolean includeSuppressed, Kev kev, Epss epss, Baseline baseline, int byPackage,
                         RunInfo run) {
        this(includeSuppressed, kev, epss, baseline, byPackage, run, List.of(), Inputs.none());
    }

    /** A run without information about where it came from. */
    public ReportContext(boolean includeSuppressed, Kev kev, Epss epss, Baseline baseline, int byPackage) {
        this(includeSuppressed, kev, epss, baseline, byPackage, null);
    }

    /** A run that is not compared with an earlier one. */
    public ReportContext(boolean includeSuppressed, Kev kev, Epss epss) {
        this(includeSuppressed, kev, epss, null, 0);
    }

    /** A run without the package section in the text report. */
    public ReportContext(boolean includeSuppressed, Kev kev, Epss epss, Baseline baseline) {
        this(includeSuppressed, kev, epss, baseline, 0);
    }

    /**
     * The CISA KEV catalog used: its version (may be empty) and how many CVEs it lists, and the
     * catalog itself, for the counts of a package, which look at every CVE of a finding.
     */
    public record Kev(String version, int cves, KevCatalog catalog) {

        public Kev {
            Objects.requireNonNull(catalog, "catalog");
        }

        /** Without the catalog: what it says is used, but no CVE can be looked up. */
        public Kev(String version, int cves) {
            this(version, cves, KevCatalog.empty());
        }
    }

    /** The catalog to look CVEs up in: the one used, or an empty one. */
    public KevCatalog kevCatalog() {
        return kev == null ? KevCatalog.empty() : kev.catalog();
    }

    /** The EPSS scores used: their date (may be empty), how many CVEs, and the threshold. */
    public record Epss(String scoreDate, int cves, double threshold) {
    }

    /** No exploitation data; suppressed findings only counted. */
    public static ReportContext withoutIntel(boolean includeSuppressed) {
        return new ReportContext(includeSuppressed, null, null);
    }

    /** One line naming the data used, or empty when there was none. */
    public String intelSummary() {
        List<String> parts = new ArrayList<>();
        if (kev != null) {
            parts.add(String.format(Locale.ROOT, "CISA KEV %s (%d CVEs)",
                    kev.version().isEmpty() ? "catalog" : kev.version(), kev.cves()));
        }
        if (epss != null) {
            parts.add(String.format(Locale.ROOT, "EPSS %s(%d CVEs, threshold %s)",
                    epss.scoreDate().isEmpty() ? "" : epss.scoreDate() + " ", epss.cves(),
                    threshold()));
        }
        return String.join(", ", parts);
    }

    /** The EPSS threshold as written by a person: 0.1, not 0.1000000. Empty without EPSS. */
    public String threshold() {
        return epss == null ? "" : BigDecimal.valueOf(epss.threshold()).stripTrailingZeros().toPlainString();
    }
}
