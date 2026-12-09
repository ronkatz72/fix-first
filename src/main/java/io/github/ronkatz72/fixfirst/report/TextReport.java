package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;

import java.io.PrintStream;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Plain-text report for the terminal: a summary by severity, then one line per finding,
 * most important first.
 */
public final class TextReport {

    /**
     * Current ordering: severity, then the numeric score, then location so that output is
     * stable between runs. Exploit likelihood (EPSS) and known exploitation (CISA KEV) will
     * be added on top of this.
     */
    public static final Comparator<Finding> ORDER = Comparator
            .comparing(Finding::severity)
            .thenComparing(f -> f.securityScore().orElse(-1.0), Comparator.reverseOrder())
            .thenComparing(f -> f.location().uri())
            .thenComparingInt(f -> f.location().startLine())
            .thenComparing(Finding::tool)
            .thenComparing(Finding::ruleId);

    private static final int MAX_MESSAGE = 100;

    /** Sorts identifiers by their numbers, so CWE-89 comes before CWE-564. */
    private static final Comparator<String> NATURAL = Comparator.comparing(TextReport::naturalKey);

    private static final Pattern DIGITS = Pattern.compile("\\d+");

    private TextReport() {
    }

    public static void print(List<Finding> findings, PrintStream out) {
        print(findings, out, false);
    }

    /**
     * @param includeSuppressed when false (the default), findings the scanner marked as suppressed
     *                          are counted but not listed. When true they are listed in a
     *                          separate section after the ranked list, without a rank, so the
     *                          ranked list always matches the counts in the summary.
     */
    public static void print(List<Finding> findings, PrintStream out, boolean includeSuppressed) {
        List<Finding> active = findings.stream().filter(f -> !f.suppressed()).sorted(ORDER).toList();
        List<Finding> suppressed = findings.stream().filter(Finding::suppressed).sorted(ORDER).toList();

        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        active.forEach(f -> counts.merge(f.severity(), 1, Integer::sum));

        out.printf("%d findings: %d critical, %d high, %d medium, %d low, %d info%n",
                active.size(),
                counts.get(Severity.CRITICAL), counts.get(Severity.HIGH), counts.get(Severity.MEDIUM),
                counts.get(Severity.LOW), counts.get(Severity.INFO));
        if (!suppressed.isEmpty()) {
            out.printf(includeSuppressed
                            ? "%d more suppressed by the scanner, listed separately at the end%n"
                            : "%d more suppressed by the scanner, not listed (use --include-suppressed)%n",
                    suppressed.size());
        }
        out.println();

        int rank = 1;
        for (Finding f : active) {
            printFinding(out, String.format(Locale.ROOT, "%3d.", rank++), f);
        }

        if (includeSuppressed && !suppressed.isEmpty()) {
            out.printf("%nSuppressed by the scanner (%d), not ranked:%n%n", suppressed.size());
            for (Finding f : suppressed) {
                printFinding(out, "   -", f);
            }
        }
    }

    private static void printFinding(PrintStream out, String marker, Finding f) {
        String score = f.securitySeverity() != null
                ? String.format(Locale.ROOT, "%.1f", f.securitySeverity())
                : "-";
        out.printf("%s %-8s %4s  [%s] %s%n", marker, f.severity(), score, clean(f.tool()), clean(f.ruleId()));
        out.printf("     %s%n", clean(f.location().toString()));
        if (!f.cves().isEmpty() || !f.cwes().isEmpty()) {
            out.printf("     %s%n", Stream.concat(f.cves().stream().sorted(NATURAL), f.cwes().stream().sorted(NATURAL))
                    .collect(Collectors.joining(" ")));
        }
        out.printf("     %s%n", oneLine(f.message()));
    }

    private static String naturalKey(String id) {
        return DIGITS.matcher(id).replaceAll(m -> "0".repeat(Math.max(0, 10 - m.group().length())) + m.group());
    }

    /**
     * Every printed value comes from a scanner's output file and is untrusted: rule ids, tool
     * names and paths as much as messages. Flatten whitespace and strip control characters so a
     * crafted finding cannot inject terminal escape sequences or fake extra lines.
     * Unicode format characters (category Cf) are removed as well: they include the
     * bidirectional overrides used in "Trojan Source" attacks (CVE-2021-42574), which can make
     * text display differently from what it contains.
     */
    static String clean(String value) {
        return value.replaceAll("(?U)\\s+", " ").replaceAll("[\\p{Cntrl}\\p{Cf}]", "").strip();
    }

    /**
     * Cleans a message and shortens it to one line of the report.
     */
    static String oneLine(String message) {
        String flat = clean(message);
        if (flat.length() > MAX_MESSAGE) {
            return flat.substring(0, MAX_MESSAGE - 3) + "...";
        }
        return flat;
    }
}
