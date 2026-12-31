package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.baseline.Baseline;
import io.github.ronkatz72.fixfirst.dedupe.Duplicates;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionEntry;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.RunCoverage;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.owasp.OwaspTop10;
import io.github.ronkatz72.fixfirst.packages.PackageGroups;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Plain-text report for the terminal: a summary, then the findings in the order to fix them.
 */
public final class TextReport implements ReportFormat {

    private static final int MAX_MESSAGE = 100;

    /** Sorts identifiers by their numbers, so CWE-89 comes before CWE-564. */
    private static final Comparator<String> NATURAL = Comparator.comparing(TextReport::naturalKey);

    private static final Pattern DIGITS = Pattern.compile("\\d+");

    /** Use {@link ReportFormat#named} or the static print methods. */
    TextReport() {
    }

    /**
     * Writes the report as {@link #print(List, PrintStream, boolean, String)} does. A
     * PrintStream is used as it is, so its charset is the console's; any other stream gets UTF-8.
     */
    @Override
    public void write(List<RankedFinding> ranked, ReportContext context, OutputStream out) {
        PrintStream ps = out instanceof PrintStream p ? p : new PrintStream(out, false, StandardCharsets.UTF_8);
        print(ranked, ps, context.includeSuppressed(), context.intelSummary(), FixFirstVersion.get(),
                context.baseline(), context.byPackage(), context.kevCatalog(), context.run(), context.coverage(),
                context.exceptions());
        ps.flush();
    }

    /** Prints findings ranked by severity alone, without exploitation data. */
    public static void print(List<Finding> findings, PrintStream out) {
        print(findings, out, false);
    }

    /** Prints findings ranked by severity alone, without exploitation data. */
    public static void print(List<Finding> findings, PrintStream out, boolean includeSuppressed) {
        print(Duplicates.merge(Prioritizer.withoutIntel().rank(findings)), out, includeSuppressed, "");
    }

    /**
     * @param ranked            findings in the order to fix them, as returned by {@link Prioritizer#rank}
     *                          and, to list each issue once, {@link Duplicates#merge}
     * @param includeSuppressed when false (the default), findings the scanner marked as suppressed
     *                          are counted but not listed. When true they are listed in a
     *                          separate section after the ranked list, without a rank, so the
     *                          ranked list always matches the counts in the summary.
     * @param intelSummary      one line describing the exploitation data used, or empty if none
     */
    public static void print(List<RankedFinding> ranked, PrintStream out, boolean includeSuppressed,
                             String intelSummary) {
        print(ranked, out, includeSuppressed, intelSummary, FixFirstVersion.get());
    }

    /** @param version fix-first's version for the summary, or empty when unknown (a dev build) */
    static void print(List<RankedFinding> ranked, PrintStream out, boolean includeSuppressed,
                      String intelSummary, String version) {
        print(ranked, out, includeSuppressed, intelSummary, version, null, 0, KevCatalog.empty(), null, List.of(),
                Exceptions.NONE);
    }

    private static void print(List<RankedFinding> ranked, PrintStream out, boolean includeSuppressed,
                              String intelSummary, String version, Baseline baseline, int byPackage,
                              KevCatalog kevCatalog, RunInfo run, List<RunCoverage> coverage,
                              Exceptions exceptions) {
        List<RankedFinding> active = ranked.stream().filter(r -> !r.finding().suppressed()).toList();
        List<RankedFinding> suppressed = ranked.stream().filter(r -> r.finding().suppressed()).toList();

        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        active.forEach(r -> counts.merge(r.priority(), 1, Integer::sum));

        out.printf("%d findings: %d critical, %d high, %d medium, %d low, %d info%n",
                active.size(),
                counts.get(Severity.CRITICAL), counts.get(Severity.HIGH), counts.get(Severity.MEDIUM),
                counts.get(Severity.LOW), counts.get(Severity.INFO));
        int duplicates = active.stream().mapToInt(r -> r.duplicates().size()).sum();
        if (duplicates > 0) {
            out.printf("%d duplicate %s merged: the same issue reported by more than one tool is listed once%n",
                    duplicates, duplicates == 1 ? "report" : "reports");
        }
        Map<String, Integer> byScanner = ScannerCounts.of(active);
        if (!byScanner.isEmpty()) {
            // Not a rank and a priority: the action counts the findings by lines like that.
            out.printf("Reported by scanner: %s%s%n",
                    String.join(", ", byScanner.entrySet().stream()
                            .map(e -> clean(e.getKey()) + " " + e.getValue()).toList()),
                    duplicates > 0 ? " (an issue that several scanners reported counts for each)" : "");
        }
        // What each scanner says about its own run: "no findings" from one that says nothing
        // about what it scanned does not show that anything was scanned.
        for (RunCoverage scan : coverage) {
            out.printf("Scanner run: %s, %s%n", clean(scan.tool()), CoverageLines.describe(scan));
        }
        String noFindings = CoverageLines.noFindingsNote(coverage, active.size(), TextReport::clean);
        if (noFindings != null) {
            out.printf("Note: %s%n", noFindings);
        }
        if (!intelSummary.isEmpty()) {
            long inKev = active.stream().filter(RankedFinding::inKev).count();
            long raised = active.stream().filter(RankedFinding::raised).count();
            out.printf("%d known to be exploited (CISA KEV), %d raised in priority by exploitation data%n",
                    inKev, raised);
            out.printf("Exploitation data: %s%n", clean(intelSummary));
            out.println("Order within each level: known exploited (KEV) first, ransomware-related before"
                    + " others, then higher EPSS, then scanner score.");
        }
        if (!suppressed.isEmpty()) {
            out.printf(includeSuppressed
                            ? "%d more suppressed by the scanner, listed separately at the end%n"
                            : "%d more suppressed by the scanner, not listed (use --include-suppressed)%n",
                    suppressed.size());
        }
        if (exceptions.used()) {
            exceptionLines(out, exceptions, active);
        }
        Map<Finding, String> v2 = baseline == null ? Map.of() : JsonReport.fingerprintsV2(ranked);
        if (baseline != null) {
            Map<Baseline.State, Integer> states = baseline.count(active, v2);
            out.printf("Compared with a baseline of %d %s: %d new, %d disclosed, %d raised, %d lowered,"
                            + " %d unchanged, %d fixed%n",
                    baseline.findings(), baseline.findings() == 1 ? "finding" : "findings",
                    states.get(Baseline.State.NEW), states.get(Baseline.State.DISCLOSED),
                    states.get(Baseline.State.RAISED), states.get(Baseline.State.LOWERED),
                    states.get(Baseline.State.UNCHANGED), baseline.fixed(ranked, v2));
        }
        // Which fix-first made the report: ranking and fingerprints can change between versions.
        if (!version.isEmpty()) {
            out.printf("Ranked by fix-first %s%n", clean(version));
        }
        // What the person running fix-first said about the scan. Only when given: fix-first
        // does not know the time or the run, and does not read the clock.
        if (run != null) {
            out.printf("Scan run: %s%n", clean(String.join(", ", run.parts())));
        }
        // Last in the summary: a label for grouping, not part of the ranking.
        String owasp = owaspSummary(active);
        if (!owasp.isEmpty()) {
            out.println(owasp);
        }
        out.println();

        if (byPackage > 0) {
            printPackages(out, active, byPackage, kevCatalog);
        }

        int rank = 1;
        for (RankedFinding r : active) {
            printFinding(out, String.format(Locale.ROOT, "%3d.", rank++), r, state(baseline, r, v2),
                    exceptions.of(r.finding()));
        }

        if (includeSuppressed && !suppressed.isEmpty()) {
            out.printf("%nSuppressed by the scanner (%d), not ranked:%n%n", suppressed.size());
            for (RankedFinding r : suppressed) {
                printFinding(out, "   -", r, state(baseline, r, v2), exceptions.of(r.finding()));
            }
        }
    }

    /**
     * The dependency findings grouped by package, most urgent first, for example:
     * <pre>
     * By package (2 packages, 13 findings):
     *   CRITICAL  com.thoughtworks.xstream:xstream 1.4.5 (maven): 12 findings, 11 vulnerabilities, 2 known exploited, EPSS up to 0.97, pom.xml
     *   HIGH      org.example:lib 1.0 (maven): 1 finding, 1 vulnerability, pom.xml
     * </pre>
     * A line starts with a priority and never with a rank such as "1. CRITICAL": the action
     * counts the findings of the report by lines like that. Names come from the scanners, so
     * they are cleaned like every other text of a scanner.
     */
    private static void printPackages(PrintStream out, List<RankedFinding> active, int limit,
                                      KevCatalog kevCatalog) {
        List<PackageGroups.Group> groups = PackageGroups.of(active, kevCatalog);
        if (groups.isEmpty()) {
            return;
        }
        int findings = groups.stream().mapToInt(g -> g.findings().size()).sum();
        out.printf("By package (%d %s, %d %s):%n", groups.size(), groups.size() == 1 ? "package" : "packages",
                findings, findings == 1 ? "finding" : "findings");
        List<PackageGroups.Group> shown = groups.subList(0, Math.min(limit, groups.size()));
        for (PackageGroups.Group g : shown) {
            List<String> facts = new ArrayList<>();
            facts.add(count(g.findings().size(), "finding", "findings"));
            facts.add(count(g.vulnerabilities(), "vulnerability", "vulnerabilities"));
            if (g.knownExploited() > 0) {
                facts.add(g.knownExploited() + " known exploited");
            }
            if (g.maxEpss().isPresent()) {
                facts.add("EPSS up to " + epssScore(g.maxEpss().getAsDouble()));
            }
            List<String> manifests = g.manifests().stream().map(TextReport::clean).toList();
            facts.add(manifests.size() <= 3 ? String.join(", ", manifests)
                    : String.join(", ", manifests.subList(0, 3)) + " and " + (manifests.size() - 3) + " more");
            out.printf("  %-8s  %s %s%s: %s%n", g.priority(), clean(g.name()), clean(g.version()),
                    g.ecosystem() == null ? "" : " (" + g.ecosystem() + ")", String.join(", ", facts));
            if (!g.fixes().isEmpty()) {
                out.printf("            fixed versions reported: %s%n",
                        String.join("; ", g.fixes().stream().map(TextReport::fixText).toList()));
            }
        }
        if (groups.size() > limit) {
            int more = groups.size() - limit;
            // Not a number and a priority, like a finding: the action counts those.
            out.printf("  and %d more %s, all of them are in the JSON report%n", more,
                    more == 1 ? "package" : "packages");
        }
        if (shown.stream().anyMatch(g -> g.fixes().stream().anyMatch(f -> !f.versions().isEmpty()))) {
            // The scanners looked at the installed version only. A fixed version can have a
            // vulnerability of its own (log4j 2.15.0 had one), so say what the line does not.
            // Not when no version is shown: there is no fixed version to be careful about.
            // Not a number and a priority either: the action counts those.
            out.println("  A fixed version closes what the scanners found in the installed one."
                    + " No scanner checked the fixed version itself, so scan again after upgrading.");
        }
        out.println();
    }

    /**
     * What a scanner reported as the fix, for example {@code Trivy 2.15.0, 2.17.1 (for 2 of 3
     * findings, none reported for 1)}. The versions are those of different vulnerabilities, so
     * the line never says that one of them fixes the package.
     */
    private static String fixText(PackageGroups.ScannerFix fix) {
        if (fix.versions().isEmpty() && fix.noInformation() == 0) {
            // The scanner said for every finding that there is no fix. The counts below would
            // only repeat that ("none (for 0 of 1 finding, none reported for 1)").
            return clean(fix.scanner()) + " none reported";
        }
        int total = fix.withFix() + fix.noFixReported() + fix.noInformation();
        List<String> notes = new ArrayList<>();
        if (fix.withFix() < total) {
            notes.add("for " + fix.withFix() + " of " + total + " " + (total == 1 ? "finding" : "findings"));
        }
        if (fix.noFixReported() > 0) {
            notes.add("none reported for " + fix.noFixReported());
        }
        String versions = fix.versions().isEmpty() ? "none"
                : String.join(", ", fix.versions().stream().map(TextReport::clean).toList());
        return clean(fix.scanner()) + " " + versions + (notes.isEmpty() ? "" : " (" + String.join(", ", notes) + ")");
    }

    private static String count(int n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }

    /** The state column, padded to the longest label; empty without a baseline. */
    private static String state(Baseline baseline, RankedFinding r, Map<Finding, String> v2) {
        return baseline == null ? ""
                : String.format(Locale.ROOT, "%-9s  ", baseline.stateOf(r, v2.get(r.finding())).label());
    }

    /**
     * What the exceptions did, in the summary: the counts, then each entry that matches no
     * finding with what to do about it. At most {@link #MAX_STALE_LISTED} are listed; the JSON
     * report has all of them. The values come from the exceptions file, so they are cleaned.
     */
    private static void exceptionLines(PrintStream out, Exceptions exceptions, List<RankedFinding> active) {
        List<ExceptionEntry> stale = exceptions.stale();
        out.println(String.format(Locale.ROOT,
                "Exceptions: %d accepted, %d expired and counted again, %d matching no finding",
                exceptions.acceptedCount(active), exceptions.expiredCount(active), stale.size()));
        for (ExceptionEntry e : stale.subList(0, Math.min(stale.size(), MAX_STALE_LISTED))) {
            out.printf("Exception matching no finding: %s (expires %s). %s%n", clean(e.describe()), e.expires(),
                    Exceptions.STALE_ADVICE);
        }
        if (stale.size() > MAX_STALE_LISTED) {
            out.printf("and %d more exceptions matching no finding, all of them are in the JSON report%n",
                    stale.size() - MAX_STALE_LISTED);
        }
    }

    private static final int MAX_STALE_LISTED = Exceptions.MAX_STALE_LISTED;

    private static void printFinding(PrintStream out, String marker, RankedFinding r, String state,
                                     Exceptions.Applied exception) {
        Finding f = r.finding();
        String score = f.securitySeverity() != null
                ? String.format(Locale.ROOT, "%.1f", f.securitySeverity())
                : "-";
        // The state comes before the tool and rule: scanner text must not be able to imitate it.
        // An exception is marked here too, where a scanner's text cannot reach: a line below can
        // be imitated by a message, this part of the line cannot.
        String mark = exception == null ? "" : exception.accepts() ? "[accepted] " : "[exception expired] ";
        out.printf("%s %-8s %4s  %s%s[%s] %s%n", marker, r.priority(), score, state, mark, clean(f.tool()),
                clean(f.ruleId()));
        out.printf("     %s%n", clean(f.location().toString()));
        if (exception != null) {
            ExceptionEntry e = exception.entry();
            // A line of its own, in fix-first's words: the reason and the approver are text from
            // the exceptions file, not from a scanner, but they are cleaned the same way.
            out.printf("     %s%n", exception.accepts()
                    ? "accepted until " + e.expires() + " by " + clean(e.approvedBy()) + ": " + clean(e.reason())
                            + (e.ticket() == null ? "" : " (" + clean(e.ticket()) + ")")
                    : "exception expired on " + e.expires() + " (approved by " + clean(e.approvedBy()) + ")"
                            + (f.suppressed() ? "" : ", so this finding counts again"));
        }

        List<String> tags = new ArrayList<>();
        f.cves().stream().sorted(NATURAL).forEach(tags::add);
        f.cwes().stream().sorted(NATURAL).forEach(tags::add);
        if (r.inKev()) {
            tags.add("KEV");
        }
        if (r.epss() != null) {
            String top = topShare(r.epssPercentile());
            tags.add("EPSS " + epssScore(r.epss()) + (top.isEmpty() ? "" : " (" + top + ")"));
        }
        // Last: a label for grouping, after the data the ranking is based on.
        OwaspTop10.of(r).forEach(c -> tags.add(c.toString()));
        if (!tags.isEmpty()) {
            out.printf("     %s%n", String.join("  ", tags));
        }
        if (!r.duplicates().isEmpty()) {
            out.printf("     reported by: %s%n", String.join(", ", r.tools().stream().map(TextReport::clean).toList()));
        }
        if (!r.reasons().isEmpty()) {
            String from = r.raised() ? "raised from " + f.severity() + ": " : "";
            out.printf("     why: %s%s%n", from, String.join("; ", r.reasons()));
        }
        out.printf("     %s%n", oneLine(f.message()));
    }

    /**
     * How many findings fall in each OWASP Top 10:2025 category, one category per line with
     * its name, for example:
     * <pre>
     * OWASP Top 10:2025 categories:
     *   A01 Broken Access Control             4
     *   A05 Injection                        11
     *   none                                  3
     * </pre>
     * Only categories with findings are listed. A finding in two categories counts in both.
     * Empty when no finding has a category.
     */
    static String owaspSummary(List<RankedFinding> active) {
        Map<String, Integer> rows = owaspRows(active);
        if (rows.isEmpty()) {
            return "";
        }
        int width = rows.keySet().stream().mapToInt(String::length).max().orElse(0);
        int digits = String.valueOf(rows.values().stream().mapToInt(Integer::intValue).max().orElse(0)).length();
        StringBuilder text = new StringBuilder("OWASP Top 10:2025 categories:");
        rows.forEach((label, n) -> text.append(System.lineSeparator())
                .append(String.format(Locale.ROOT, "  %-" + width + "s  %" + digits + "d", label, n)));
        return text.toString();
    }

    /**
     * The rows of {@link #owaspSummary}: the label of each category that has findings, such as
     * {@code A05 Injection}, and how many; then {@code none} when some findings have no
     * category. Empty when no finding has one. Shared with the Markdown report.
     */
    static Map<String, Integer> owaspRows(List<RankedFinding> active) {
        Map<OwaspTop10.Category, Integer> counts = new TreeMap<>();
        int none = 0;
        for (RankedFinding r : active) {
            List<OwaspTop10.Category> categories = OwaspTop10.of(r);
            if (categories.isEmpty()) {
                none++;
            }
            categories.forEach(c -> counts.merge(c, 1, Integer::sum));
        }
        Map<String, Integer> rows = new java.util.LinkedHashMap<>();
        if (counts.isEmpty()) {
            return rows;
        }
        counts.forEach((c, n) -> rows.put(c.id() + " " + c.name(), n));
        if (none > 0) {
            rows.put("none", none);
        }
        return rows;
    }

    /** See {@link EpssScores#format(double)}. */
    static String epssScore(double epss) {
        return EpssScores.format(epss);
    }

    /**
     * Turns an EPSS percentile into "top N%" of all scored CVEs. Near the top, scores round to
     * the same three decimals (0.99638 and 0.99999 both look like "almost 1"), while the
     * percentile still says how rare such a score is.
     */
    static String topShare(Double percentile) {
        // RankedFinding already rejects these; checked here too so the formatter never turns
        // an invalid value into a plausible-looking "top 0.1%".
        if (percentile == null || !(percentile >= 0.0 && percentile <= 1.0)) {
            return "";
        }
        // Round away floating-point noise first: (1 - 0.999) * 100 is 0.1000000000000009.
        double top = Math.round((1.0 - percentile) * 100.0 * 1_000_000) / 1_000_000.0;
        if (top <= 0.1) {
            return "top 0.1%";
        }
        if (top < 1.0) {
            return String.format(Locale.ROOT, "top %.1f%%", Math.ceil(top * 10) / 10);
        }
        return String.format(Locale.ROOT, "top %d%%", (int) Math.ceil(top));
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
    public static String clean(String value) {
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
