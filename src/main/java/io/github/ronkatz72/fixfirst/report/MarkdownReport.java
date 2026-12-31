package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.baseline.Baseline;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionEntry;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.RunCoverage;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.owasp.OwaspTop10;
import io.github.ronkatz72.fixfirst.packages.PackageGroups;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The report as Markdown, for a pull request comment, the summary of a workflow run or a file in
 * a repository: the same summary, packages and findings as the text report, with the packages
 * as a table.
 *
 * <p>Everything in a report that comes from a scanner is untrusted, and Markdown is read by
 * more than a terminal: a message could add a link that looks like part of the report, an image
 * that tells its server who opened the page, or an {@code @name} that notifies someone. So
 * <b>every value from a scanner or from a data file goes into a code span</b>, where none of
 * that is rendered, and only text of fix-first's own is written as Markdown. A pipe in a value
 * in a table cell is shown as {@code ¦}, as it would end the cell.
 *
 * <p>Lines end with {@code \n} whatever the platform, and the text is UTF-8.
 */
public final class MarkdownReport implements ReportFormat {

    /**
     * A red circle in front of what is known to be exploited (CISA KEV). Markdown cannot colour
     * text, and HTML is left out on purpose, so the mark is a character that GitHub shows
     * everywhere. The word stays next to it for a viewer that shows no emoji, or a reader who
     * does not see colours. Written as an escape, so the source file's encoding cannot change it.
     */
    private static final String KEV_MARK = "\uD83D\uDD34 ";

    private static final int MAX_MANIFESTS = 3;

    /** Use {@link ReportFormat#named}. */
    MarkdownReport() {
    }

    @Override
    public void write(List<RankedFinding> ranked, ReportContext context, OutputStream out) {
        PrintStream ps = new PrintStream(out, false, StandardCharsets.UTF_8);
        ps.print(render(ranked, context, FixFirstVersion.get()));
        ps.flush();
    }

    /** @param version fix-first's version for the summary, or empty when unknown (a dev build) */
    static String render(List<RankedFinding> ranked, ReportContext context, String version) {
        List<RankedFinding> active = ranked.stream().filter(r -> !r.finding().suppressed()).toList();
        List<RankedFinding> suppressed = ranked.stream().filter(r -> r.finding().suppressed()).toList();
        Baseline baseline = context.baseline();
        Map<Finding, String> v2 = baseline == null ? Map.of() : JsonReport.fingerprintsV2(ranked);

        StringBuilder md = new StringBuilder("## fix-first\n\n");
        summary(md, ranked, active, suppressed, context, version, v2);

        Map<String, Integer> owasp = TextReport.owaspRows(active);
        if (!owasp.isEmpty()) {
            md.append("\n### OWASP Top 10:2025\n\n| Category | Findings |\n|---|---:|\n");
            // The labels are fix-first's own list of categories, not scanner text.
            owasp.forEach((label, n) -> md.append("| ").append(label).append(" | ").append(n).append(" |\n"));
        }

        if (context.byPackage() > 0) {
            packages(md, active, context.byPackage(), context.kevCatalog());
        }

        if (!active.isEmpty()) {
            md.append("\n### Findings\n\n");
            int rank = 1;
            for (RankedFinding r : active) {
                finding(md, (rank++) + ". ", r, state(baseline, r, v2), context.exceptions().of(r.finding()));
            }
        }
        if (context.includeSuppressed() && !suppressed.isEmpty()) {
            md.append("\n### Suppressed by the scanner (").append(suppressed.size()).append("), not ranked\n\n");
            for (RankedFinding r : suppressed) {
                finding(md, "- ", r, state(baseline, r, v2), context.exceptions().of(r.finding()));
            }
        }
        return md.toString();
    }

    private static void summary(StringBuilder md, List<RankedFinding> ranked, List<RankedFinding> active,
                                List<RankedFinding> suppressed, ReportContext context, String version,
                                Map<Finding, String> v2) {
        Map<Severity, Integer> counts = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            counts.put(s, 0);
        }
        active.forEach(r -> counts.merge(r.priority(), 1, Integer::sum));
        md.append("- **").append(count(active.size(), "finding", "findings")).append(":** ")
                .append(counts.get(Severity.CRITICAL)).append(" critical, ")
                .append(counts.get(Severity.HIGH)).append(" high, ")
                .append(counts.get(Severity.MEDIUM)).append(" medium, ")
                .append(counts.get(Severity.LOW)).append(" low, ")
                .append(counts.get(Severity.INFO)).append(" info\n");

        int duplicates = active.stream().mapToInt(r -> r.duplicates().size()).sum();
        if (duplicates > 0) {
            md.append("- ").append(count(duplicates, "duplicate report", "duplicate reports"))
                    .append(" merged: the same issue reported by more than one tool is listed once\n");
        }
        Map<String, Integer> byScanner = ScannerCounts.of(active);
        if (!byScanner.isEmpty()) {
            List<String> parts = new ArrayList<>();
            byScanner.forEach((tool, n) -> parts.add(code(tool) + " " + n));
            md.append("- Reported by scanner: ").append(String.join(", ", parts))
                    .append(duplicates > 0 ? " (an issue that several scanners reported counts for each)" : "")
                    .append('\n');
        }
        for (RunCoverage scan : context.coverage()) {
            md.append("- Scanner run: ").append(code(scan.tool())).append(", ")
                    .append(CoverageLines.describe(scan)).append('\n');
        }
        String noFindings = CoverageLines.noFindingsNote(context.coverage(), active.size(), MarkdownReport::code);
        if (noFindings != null) {
            md.append("- ").append(noFindings).append('\n');
        }
        String intel = context.intelSummary();
        if (!intel.isEmpty()) {
            long inKev = active.stream().filter(RankedFinding::inKev).count();
            long raised = active.stream().filter(RankedFinding::raised).count();
            md.append("- ").append(inKev > 0 ? KEV_MARK : "").append("**").append(inKev)
                    .append(" known to be exploited (CISA KEV)**, ").append(raised)
                    .append(" raised in priority by exploitation data\n");
            md.append("- Exploitation data: ").append(code(intel)).append('\n');
            md.append("- Order within each level: known exploited (KEV) first, ransomware-related before"
                    + " others, then higher EPSS, then scanner score.\n");
        }
        if (!suppressed.isEmpty()) {
            md.append("- ").append(suppressed.size()).append(context.includeSuppressed()
                    ? " more suppressed by the scanner, listed separately at the end\n"
                    : " more suppressed by the scanner, not listed (use `--include-suppressed`)\n");
        }
        if (context.exceptions().used()) {
            exceptionLines(md, context.exceptions(), active);
        }
        Baseline baseline = context.baseline();
        if (baseline != null) {
            Map<Baseline.State, Integer> states = baseline.count(active, v2);
            md.append("- Compared with a baseline of ")
                    .append(count(baseline.findings(), "finding", "findings")).append(": ")
                    .append(states.get(Baseline.State.NEW)).append(" new, ")
                    .append(states.get(Baseline.State.DISCLOSED)).append(" disclosed, ")
                    .append(states.get(Baseline.State.RAISED)).append(" raised, ")
                    .append(states.get(Baseline.State.LOWERED)).append(" lowered, ")
                    .append(states.get(Baseline.State.UNCHANGED)).append(" unchanged, ")
                    .append(baseline.fixed(ranked, v2)).append(" fixed\n");
        }
        if (!version.isEmpty()) {
            md.append("- Ranked by fix-first ").append(code(version)).append('\n');
        }
        if (context.run() != null) {
            md.append("- Scan run: ").append(code(String.join(", ", context.run().parts()))).append('\n');
        }
    }

    private static final int MAX_STALE_LISTED = Exceptions.MAX_STALE_LISTED;

    /**
     * Text from the exceptions file in a code span, at most this long: a long value must not
     * push the findings out of the part of the report that the action shows. The JSON report
     * has the whole value.
     */
    private static final int MAX_EXCEPTION_TEXT = 200;

    private static String exceptionCode(String value) {
        return code(value.length() > MAX_EXCEPTION_TEXT ? value.substring(0, MAX_EXCEPTION_TEXT - 3) + "..." : value);
    }

    /** The counts of what the exceptions did, then each entry that matches no finding. */
    private static void exceptionLines(StringBuilder md, Exceptions exceptions, List<RankedFinding> active) {
        List<ExceptionEntry> stale = exceptions.stale();
        md.append("- Exceptions: **").append(exceptions.acceptedCount(active)).append(" accepted**, ")
                .append(exceptions.expiredCount(active)).append(" expired and counted again, ")
                .append(stale.size()).append(" matching no finding\n");
        for (ExceptionEntry e : stale.subList(0, Math.min(stale.size(), MAX_STALE_LISTED))) {
            md.append("- Exception matching no finding: ").append(exceptionCode(e.describe())).append(", expires ")
                    .append(code(e.expires().toString())).append(". ").append(Exceptions.STALE_ADVICE).append('\n');
        }
        if (stale.size() > MAX_STALE_LISTED) {
            md.append("- and ").append(stale.size() - MAX_STALE_LISTED)
                    .append(" more exceptions matching no finding, all of them are in the JSON report\n");
        }
    }

    /**
     * The dependency findings grouped by package, most urgent first, as a table. The numbers
     * and the priority are fix-first's own; the name, version, manifest and fixed versions come
     * from the scanners, so they are code spans.
     */
    private static void packages(StringBuilder md, List<RankedFinding> active, int limit,
                                 KevCatalog kevCatalog) {
        List<PackageGroups.Group> groups = PackageGroups.of(active, kevCatalog);
        if (groups.isEmpty()) {
            return;
        }
        int findings = groups.stream().mapToInt(g -> g.findings().size()).sum();
        md.append("\n### By package\n\n")
                .append(count(groups.size(), "package", "packages")).append(", ")
                .append(count(findings, "finding", "findings")).append("\n\n");
        md.append("| Priority | Package | Findings | Vulnerabilities | Known exploited | EPSS up to"
                + " | Fixed versions | Manifest |\n");
        md.append("|---|---|---:|---:|---:|---:|---|---|\n");
        List<PackageGroups.Group> shown = groups.subList(0, Math.min(limit, groups.size()));
        for (PackageGroups.Group g : shown) {
            md.append("| ").append(g.priority())
                    .append(" | ").append(cell(g.name() + " " + g.version()))
                    .append(g.ecosystem() == null ? "" : " (" + cell(g.ecosystem()) + ")")
                    .append(" | ").append(g.findings().size())
                    .append(" | ").append(g.vulnerabilities())
                    .append(" | ").append(g.knownExploited() > 0 ? KEV_MARK + "**KEV (" + g.knownExploited() + ")**" : "-")
                    .append(" | ").append(g.maxEpss().isPresent() ? TextReport.epssScore(g.maxEpss().getAsDouble()) : "-")
                    .append(" | ").append(fixes(g))
                    .append(" | ").append(manifests(g))
                    .append(" |\n");
        }
        if (groups.size() > limit) {
            int more = groups.size() - limit;
            md.append("\nand ").append(more).append(" more ").append(more == 1 ? "package" : "packages")
                    .append(", all of them are in the JSON report\n");
        }
        if (shown.stream().anyMatch(g -> g.fixes().stream().anyMatch(f -> !f.versions().isEmpty()))) {
            // The scanners looked at the installed version only. A fixed version can have a
            // vulnerability of its own (log4j 2.15.0 had one), so say what the table does not.
            // Not when no version is shown: there is no fixed version to be careful about.
            md.append("\nA fixed version closes what the scanners found in the installed one."
                    + " No scanner checked the fixed version itself, so scan again after upgrading.\n");
        }
    }

    /**
     * What each scanner reported as the fix, for example {@code Trivy 1.4.15, 1.4.20 (for 11 of
     * 12 findings, none reported for 1)}. The versions are those of different vulnerabilities, so
     * the cell never says that one of them fixes the package.
     */
    private static String fixes(PackageGroups.Group g) {
        if (g.fixes().isEmpty()) {
            return "-";
        }
        List<String> parts = new ArrayList<>();
        for (PackageGroups.ScannerFix fix : g.fixes()) {
            if (fix.versions().isEmpty() && fix.noInformation() == 0) {
                // The scanner said for every finding that there is no fix. The counts below
                // would only repeat that ("none (for 0 of 1 finding, none reported for 1)").
                parts.add(cell(fix.scanner()) + " none reported");
                continue;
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
                    : String.join(", ", fix.versions().stream().map(MarkdownReport::cell).toList());
            parts.add(cell(fix.scanner()) + " " + versions + (notes.isEmpty() ? "" : " (" + String.join(", ", notes) + ")"));
        }
        return String.join("; ", parts);
    }

    private static String manifests(PackageGroups.Group g) {
        List<String> all = g.manifests().stream().map(MarkdownReport::cell).toList();
        if (all.size() <= MAX_MANIFESTS) {
            return String.join(", ", all);
        }
        return String.join(", ", all.subList(0, MAX_MANIFESTS)) + " and " + (all.size() - MAX_MANIFESTS) + " more";
    }

    /**
     * One finding as a list item with the facts below it, in the order of the text report. The
     * baseline state is a line of its own, as fix-first's own word, so that no scanner text
     * can imitate it.
     */
    private static void finding(StringBuilder md, String marker, RankedFinding r, String state,
                                Exceptions.Applied exception) {
        Finding f = r.finding();
        String indent = " ".repeat(marker.length());
        String score = f.securitySeverity() != null
                ? String.format(Locale.ROOT, "%.1f", f.securitySeverity())
                : "-";
        md.append(marker).append("**").append(r.priority()).append("**, score ").append(score).append(": ")
                .append(code("[" + f.tool() + "] " + f.ruleId())).append('\n');
        if (!state.isEmpty()) {
            md.append(indent).append("- State: **").append(state).append("**\n");
        }
        md.append(indent).append("- Location: ").append(code(f.location().toString())).append('\n');
        if (exception != null) {
            ExceptionEntry e = exception.entry();
            // The reason, the approver and the ticket are text from the exceptions file: code spans.
            if (exception.accepts()) {
                md.append(indent).append("- Exception: **accepted** until ").append(code(e.expires().toString()))
                        .append(" by ").append(exceptionCode(e.approvedBy())).append(": ").append(exceptionCode(e.reason()))
                        .append(e.ticket() == null ? "" : ", ticket " + exceptionCode(e.ticket())).append('\n');
            } else {
                md.append(indent).append("- Exception: **expired** on ").append(code(e.expires().toString()))
                        .append(" (approved by ").append(exceptionCode(e.approvedBy()))
                        .append(f.suppressed() ? ")\n" : "), so this finding counts again\n");
            }
        }

        List<String> tags = new ArrayList<>();
        f.cves().stream().sorted().forEach(c -> tags.add(code(c)));
        f.cwes().stream().sorted().forEach(c -> tags.add(code(c)));
        if (r.inKev()) {
            tags.add(KEV_MARK + "**KEV**");
        }
        if (r.epss() != null) {
            String top = TextReport.topShare(r.epssPercentile());
            tags.add("EPSS " + TextReport.epssScore(r.epss()) + (top.isEmpty() ? "" : " (" + top + ")"));
        }
        // The names of the categories are fix-first's own list.
        OwaspTop10.of(r).forEach(c -> tags.add(c.toString()));
        if (!tags.isEmpty()) {
            md.append(indent).append("- Details: ").append(String.join(", ", tags)).append('\n');
        }
        if (!r.duplicates().isEmpty()) {
            md.append(indent).append("- Reported by: ")
                    .append(String.join(", ", r.tools().stream().map(MarkdownReport::code).toList())).append('\n');
        }
        if (!r.reasons().isEmpty()) {
            String from = r.raised() ? "raised from " + f.severity() + ": " : "";
            md.append(indent).append("- Why: ").append(code(from + String.join("; ", r.reasons()))).append('\n');
        }
        md.append(indent).append("- Message: ").append(code(TextReport.oneLine(f.message()))).append('\n');
    }

    private static String state(Baseline baseline, RankedFinding r, Map<Finding, String> v2) {
        return baseline == null ? "" : baseline.stateOf(r, v2.get(r.finding())).label();
    }

    private static String count(int n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }

    /**
     * A value from a scanner or a data file as a code span, on one line and without control
     * characters (see {@link TextReport#clean}). The fence is longer than any run of backticks in
     * the value, so the value cannot end the span early, and a value that starts or ends with a
     * backtick gets the one space on each side that Markdown takes off again. Nothing inside is
     * rendered: no link, no image, no mention, no HTML.
     */
    static String code(String value) {
        String text = TextReport.clean(value);
        if (text.isEmpty()) {
            return "-";
        }
        int longest = 0;
        int run = 0;
        for (int i = 0; i < text.length(); i++) {
            run = text.charAt(i) == '`' ? run + 1 : 0;
            longest = Math.max(longest, run);
        }
        String fence = "`".repeat(longest + 1);
        String pad = text.startsWith("`") || text.endsWith("`") ? " " : "";
        return fence + pad + text + pad + fence;
    }

    /**
     * A value in a table cell: a code span in which a pipe is shown as {@code ¦}. An escaped
     * pipe would work in most cases, but not after a backslash, and a path can end in one.
     */
    static String cell(String value) {
        return code(value.replace('|', '\u00a6'));
    }
}
