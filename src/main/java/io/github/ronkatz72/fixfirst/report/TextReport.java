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
            .thenComparing(f -> f.securitySeverity().orElse(-1.0), Comparator.reverseOrder())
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
        List<Finding> sorted = findings.stream().sorted(ORDER).toList();

        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        sorted.forEach(f -> counts.merge(f.severity(), 1, Integer::sum));

        out.printf("%d findings: %d critical, %d high, %d medium, %d low, %d info%n%n",
                sorted.size(),
                counts.get(Severity.CRITICAL), counts.get(Severity.HIGH), counts.get(Severity.MEDIUM),
                counts.get(Severity.LOW), counts.get(Severity.INFO));

        int rank = 1;
        for (Finding f : sorted) {
            String score = f.securitySeverity().isPresent()
                    ? String.format(Locale.ROOT, "%.1f", f.securitySeverity().getAsDouble())
                    : "-";
            out.printf("%3d. %-8s %4s  [%s] %s%n", rank++, f.severity(), score, f.tool(), f.ruleId());
            out.printf("     %s%n", f.location());
            if (!f.cves().isEmpty() || !f.cwes().isEmpty()) {
                out.printf("     %s%n", Stream.concat(f.cves().stream().sorted(NATURAL), f.cwes().stream().sorted(NATURAL))
                        .collect(Collectors.joining(" ")));
            }
            out.printf("     %s%n", oneLine(f.message()));
        }
    }

    private static String naturalKey(String id) {
        return DIGITS.matcher(id).replaceAll(m -> "0".repeat(Math.max(0, 10 - m.group().length())) + m.group());
    }

    /**
     * Messages come from scanners and can contain newlines and terminal control characters.
     * Flatten them and strip control characters so a crafted finding cannot rewrite the
     * terminal output.
     */
    static String oneLine(String message) {
        String flat = message.replaceAll("\\s+", " ").replaceAll("\\p{Cntrl}", "").strip();
        if (flat.length() > MAX_MESSAGE) {
            return flat.substring(0, MAX_MESSAGE - 3) + "...";
        }
        return flat;
    }
}
