package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

import static io.github.ronkatz72.fixfirst.report.JsonReportTest.code;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.raisedByKev;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MarkdownReportTest {

    /** A code span: backticks, then text without a run of that many, then the same backticks. */
    private static final Pattern CODE_SPAN = Pattern.compile("(?<!`)(`+)(?!`)(.+?)(?<!`)\\1(?!`)");

    /**
     * The red circle that marks what is known to be exploited. Markdown has no colour, so it is a
     * character; the word KEV always stands next to it.
     */
    private static final String RED = "\uD83D\uDD34";

    private static String render(ReportContext context, RankedFinding... findings) {
        return MarkdownReport.render(List.of(findings), context, "");
    }

    private static String render(RankedFinding... findings) {
        return render(ReportContext.withoutIntel(false), findings);
    }

    private static String renderByPackage(int byPackage, RankedFinding... findings) {
        return render(new ReportContext(false, null, null, null, byPackage), findings);
    }

    /** Whole lines, as a test must not depend on the line separator. */
    private static boolean hasLine(String out, String line) {
        return out.lines().anyMatch(line::equals);
    }

    private static RankedFinding dependency(String cve, String pkg, Severity severity) {
        Finding f = new Finding("Trivy", cve, severity, null, "Package: " + pkg + "\nInstalled Version: 1.0",
                new Location("pom.xml", 0), Set.of(), Set.of(cve), false);
        return new RankedFinding(f, severity, null, null, null, null, List.of());
    }

    private static RankedFinding scanned(String tool, String ruleId, String message, String uri) {
        Finding f = new Finding(tool, ruleId, Severity.HIGH, null, message, new Location(uri, 3),
                Set.of(), Set.of(), false);
        return new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of());
    }

    /** What is left of a line when its code spans are taken out: the Markdown that is rendered. */
    private static String outsideCodeSpans(String line) {
        return CODE_SPAN.matcher(line).replaceAll("");
    }

    @Test
    void writesTheSummaryAndThenTheFindingsInTheOrderOfTheRanking() {
        String out = render(dependency("CVE-2024-0001", "org.example:a", Severity.HIGH),
                dependency("CVE-2024-0002", "org.example:b", Severity.LOW));

        assertTrue(out.startsWith("## fix-first\n\n"), out);
        assertTrue(hasLine(out, "- **2 findings:** 0 critical, 1 high, 0 medium, 1 low, 0 info"), out);
        assertTrue(hasLine(out, "### Findings"), out);
        assertTrue(out.indexOf("1. **HIGH**") < out.indexOf("2. **LOW**"), out);
        assertTrue(hasLine(out, "1. **HIGH**, score -: `[Trivy] CVE-2024-0001`"), out);
        assertTrue(hasLine(out, "   - Location: `pom.xml`"), out);
    }

    @Test
    void saysOneFindingInTheSingular() {
        assertTrue(hasLine(render(dependency("CVE-2024-0001", "org.example:a", Severity.HIGH)),
                "- **1 finding:** 0 critical, 1 high, 0 medium, 0 low, 0 info"));
    }

    @Test
    void anEmptyReportIsOnlyTheSummary() {
        String out = render();

        assertTrue(hasLine(out, "- **0 findings:** 0 critical, 0 high, 0 medium, 0 low, 0 info"), out);
        assertFalse(out.contains("### "), out);
    }

    @Test
    void indentsTheFactsOfAFindingBelowItsNumberWhateverTheWidthOfTheNumber() {
        RankedFinding[] twelve = new RankedFinding[12];
        for (int i = 0; i < twelve.length; i++) {
            twelve[i] = dependency("CVE-2024-" + String.format("%04d", i), "org.example:p" + i, Severity.HIGH);
        }

        String out = render(twelve);

        // "12. " is four characters wide, so the facts of the twelfth start with four spaces:
        // with three they would not belong to the item.
        assertTrue(hasLine(out, "12. **HIGH**, score -: `[Trivy] CVE-2024-0011`"), out);
        assertTrue(hasLine(out, "    - Location: `pom.xml`"), out);
        assertTrue(hasLine(out, "   - Location: `pom.xml`"), "and a single digit has three: " + out);
    }

    @Test
    void putsEveryValueFromAScannerInACodeSpanSoThatNothingInItIsRendered() {
        String message = "click [here](https://evil.example/login) ![x](https://evil.example/p.png?q=1)"
                + " @octocat #12 :smile: <script>alert(1)</script> <b>bold</b> https://evil.example";
        RankedFinding hostile = scanned("[t](https://evil.example)", "![r](https://evil.example/r.png)",
                message, "@octocat/#12 <img src=x>.java");

        String out = renderByPackage(ReportContext.ALL_PACKAGES, hostile);

        for (String line : out.split("\n")) {
            String rendered = outsideCodeSpans(line);
            for (String bad : List.of("](", "![", "@octocat", "#12", ":smile:", "<script", "<b>", "<img",
                    "evil.example")) {
                assertFalse(rendered.contains(bad), "'" + bad + "' is rendered in: " + line);
            }
        }
        assertTrue(out.contains("`click [here](https://evil.example/login)"), "the text itself is kept: " + out);
    }

    @Test
    void doesNotLetAValueFromAScannerStartNewMarkdownBlocksOrLines() {
        RankedFinding hostile = scanned("Trivy", "r", "line one\n\n# A heading\n- a list item\n```\nnot code",
                "a\r\n## b.java");

        String out = render(hostile);

        for (String line : out.split("\n")) {
            assertFalse(line.startsWith("# A heading") || line.startsWith("- a list") || line.startsWith("```"),
                    line);
        }
        // The message has a run of three backticks, so the fence has four.
        assertTrue(out.contains("- Message: ````line one # A heading - a list item ``` not code````"), out);
        assertTrue(out.contains("- Location: `a ## b.java:3`"), out);
    }

    @Test
    void aValueWithBackticksCannotEndItsCodeSpanEarly() {
        assertEquals("`plain`", MarkdownReport.code("plain"));
        assertEquals("```a`b``c```", MarkdownReport.code("a`b``c"));
        assertEquals("`` `x` ``", MarkdownReport.code("`x`"));
        assertEquals("`` `x ``", MarkdownReport.code("`x"));
        assertEquals("`` x` ``", MarkdownReport.code("x`"));
        assertEquals("`` ` ``", MarkdownReport.code("`"));
    }

    @Test
    void saysNothingAboutFixedVersionsWhenOnlyPackagesWithoutOneAreShown() {
        Finding withFix = new Finding("Trivy", "CVE-2024-0002", Severity.LOW, null,
                "Package: org.example:b\nInstalled Version: 1.0\nFixed Version: 1.2",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0002"), false);

        String out = renderByPackage(1,
                dependency("CVE-2024-0001", "org.example:a", Severity.CRITICAL),
                new RankedFinding(withFix, Severity.LOW, null, null, null, null, List.of()));

        assertTrue(hasLine(out, "and 1 more package, all of them are in the JSON report"), out);
        assertFalse(out.contains("fixed version"), "the note is for the packages in the table: " + out);
    }

    @Test
    void putsEveryValueOfASuppressedFindingInACodeSpanToo() {
        Finding f = new Finding("[t](https://evil.example)", "![r](https://evil.example/r.png)", Severity.HIGH,
                null, "click [here](https://evil.example) @octocat #12 <script>x</script>",
                new Location("@octocat/<img src=x>.java", 3), Set.of(), Set.of(), true);

        String out = render(ReportContext.withoutIntel(true),
                new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of()));

        assertTrue(out.contains("### Suppressed by the scanner (1), not ranked"), out);
        for (String line : out.split("\n")) {
            String rendered = outsideCodeSpans(line);
            for (String bad : List.of("](", "![", "@octocat", "#12", "<script", "<img", "evil.example")) {
                assertFalse(rendered.contains(bad), "'" + bad + "' is rendered in: " + line);
            }
        }
    }

    @Test
    void aCodeSpanIsOneLineWithoutControlCharacters() {
        assertEquals("`a b`", MarkdownReport.code("a\n\tb"));
        assertEquals("`ab`", MarkdownReport.code("a\u001bb"));
        assertEquals("`ab`", MarkdownReport.code("a\u202Eb"));
    }

    @Test
    void anEmptyValueIsADashAndNotAnEmptyCodeSpan() {
        assertEquals("-", MarkdownReport.code(""));
        assertEquals("-", MarkdownReport.code(" \n "));
    }

    @Test
    void showsAPipeInATableCellAsABrokenBarSoThatItCannotEndTheCell() {
        String out = renderByPackage(ReportContext.ALL_PACKAGES,
                dependency("CVE-2024-0001", "org|evil|x\\", Severity.HIGH));

        String table = out.substring(out.indexOf("### By package"), out.indexOf("### Findings"));
        List<String> rows = table.lines().filter(l -> l.startsWith("|")).toList();
        long cells = rows.get(0).chars().filter(c -> c == '|').count();
        assertTrue(rows.size() >= 3, out);
        for (String row : rows) {
            assertEquals(cells, row.chars().filter(c -> c == '|').count(), "same cells as the header: " + row);
        }
        assertTrue(out.contains("org\u00a6evil\u00a6x\\"), out);
    }

    @Test
    void listsPackagesAsATableBeforeTheFindingsOnlyWhenAsked() {
        RankedFinding a = dependency("CVE-2024-0001", "org.example:lib", Severity.HIGH);
        RankedFinding b = dependency("CVE-2024-0002", "org.example:lib", Severity.LOW);

        String with = renderByPackage(ReportContext.ALL_PACKAGES, a, b);

        assertTrue(hasLine(with, "### By package"), with);
        assertTrue(hasLine(with, "1 package, 2 findings"), with);
        assertTrue(hasLine(with, "| Priority | Package | Findings | Vulnerabilities | Known exploited | EPSS up to"
                + " | Fixed versions | Manifest |"), with);
        assertTrue(hasLine(with, "|---|---|---:|---:|---:|---:|---|---|"), with);
        assertTrue(hasLine(with, "| HIGH | `org.example:lib 1.0` (`maven`) | 2 | 2 | - | - | - | `pom.xml` |"), with);
        assertTrue(with.indexOf("### By package") < with.indexOf("### Findings"), "packages come first: " + with);
        assertFalse(renderByPackage(0, a, b).contains("By package"));
    }

    @Test
    void marksOnlyThePackageWithKnownExploitedVulnerabilitiesInTheTable() {
        String out = renderByPackage(ReportContext.ALL_PACKAGES, raisedByKev(),
                dependency("CVE-2024-0002", "org.example:other", Severity.LOW));

        assertTrue(out.lines().anyMatch(l -> l.startsWith("| CRITICAL | `org.example:lib 1.0`")
                && l.contains(" | 1 | 1 | " + RED + " **KEV (1)** | 0.944 | ")), out);
        assertTrue(out.lines().anyMatch(l -> l.startsWith("| LOW | `org.example:other 1.0`")
                && l.contains(" | 1 | 1 | - | - | ")), out);
        assertEquals(1, out.lines().filter(l -> l.startsWith("|") && l.contains(RED)).count(),
                "one row is marked: " + out);
    }

    @Test
    void showsNoRedMarkWhenNothingIsKnownToBeExploited() {
        ReportContext context = new ReportContext(false,
                new ReportContext.Kev("2026.12.08", 1815), new ReportContext.Epss("2026-12-08", 421025, 0.1),
                null, ReportContext.ALL_PACKAGES);

        String out = render(context, dependency("CVE-2024-0002", "org.example:other", Severity.LOW));

        assertTrue(hasLine(out, "- **0 known to be exploited (CISA KEV)**, 0 raised in priority by exploitation data"), out);
        assertFalse(out.contains(RED), out);
    }

    @Test
    void listsOnlyTheFirstPackagesWhenALimitIsGiven() {
        String out = renderByPackage(2,
                dependency("CVE-2024-0001", "org.example:a", Severity.CRITICAL),
                dependency("CVE-2024-0002", "org.example:b", Severity.HIGH),
                dependency("CVE-2024-0003", "org.example:c", Severity.LOW));

        assertTrue(hasLine(out, "3 packages, 3 findings"), "the counts are of all: " + out);
        assertTrue(out.contains("`org.example:a 1.0`") && out.contains("`org.example:b 1.0`"), out);
        assertFalse(out.contains("| LOW | `org.example:c 1.0`"), out);
        assertTrue(hasLine(out, "and 1 more package, all of them are in the JSON report"), out);
    }

    @Test
    void showsTheFixedVersionsOfEachScannerAndSaysThatTheFixItselfWasNotChecked() {
        Finding a = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version: 1.2, 1.4",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);

        String out = renderByPackage(ReportContext.ALL_PACKAGES,
                new RankedFinding(a, Severity.HIGH, null, null, null, null, List.of()));

        assertTrue(out.contains("| `Trivy` `1.2`, `1.4` |"), out);
        assertTrue(hasLine(out, "A fixed version closes what the scanners found in the installed one."
                + " No scanner checked the fixed version itself, so scan again after upgrading."), out);
    }

    @Test
    void saysOnlyThatNoFixIsReportedWhenTheScannerGivesNoFixedVersionForTheOnlyFinding() {
        Finding a = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version:",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);

        String out = renderByPackage(ReportContext.ALL_PACKAGES,
                new RankedFinding(a, Severity.HIGH, null, null, null, null, List.of()));

        assertTrue(out.contains("| `Trivy` none reported |"), out);
        assertFalse(out.contains("for 0 of"), "no counts that only repeat it: " + out);
        assertFalse(out.contains("A fixed version closes"), "no fixed version to be careful about: " + out);
    }

    @Test
    void keepsTheNoteAboutCheckingAFixWhenAnotherScannerNamesAFixedVersion() {
        Finding trivy = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version:",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);
        Finding grype = new Finding("grype", "CVE-2024-0001-lib", Severity.HIGH, null,
                "A high vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false, null,
                "Version 1.0 is affected with an available fix in versions 2.15.0");

        String out = renderByPackage(ReportContext.ALL_PACKAGES,
                new RankedFinding(trivy, Severity.HIGH, null, null, null, null, List.of(), List.of(grype)));

        assertTrue(out.contains("| `Trivy` none reported; `grype` `2.15.0` |"), out);
        assertTrue(out.contains("A fixed version closes"), "one scanner names a version: " + out);
    }

    @Test
    void doesNotMentionFixedVersionsWhenNoPackageShowsAny() {
        String out = renderByPackage(ReportContext.ALL_PACKAGES,
                dependency("CVE-2024-0001", "org.example:a", Severity.HIGH));

        assertFalse(out.contains("fixed version"), out);
    }

    @Test
    void showsKevEpssAndTheReasonsOfAFindingThatExploitationDataRaised() {
        ReportContext context = new ReportContext(false,
                new ReportContext.Kev("2026.12.08", 1815), new ReportContext.Epss("2026-12-08", 421025, 0.1));

        String out = render(context, raisedByKev());

        assertTrue(hasLine(out, "- " + RED + " **1 known to be exploited (CISA KEV)**, 1 raised in priority by exploitation data"), out);
        assertTrue(hasLine(out, "- Exploitation data: `CISA KEV 2026.12.08 (1815 CVEs), EPSS 2026-12-08 (421025 CVEs,"
                + " threshold 0.1)`"), out);
        assertTrue(hasLine(out, "1. **CRITICAL**, score 7.5: `[Trivy] CVE-2021-44228`"), out);
        assertTrue(out.contains("- Details: `CVE-2021-44228`, " + RED + " **KEV**, EPSS 0.944 (top 0.1%)"), out);
        assertTrue(hasLine(out, "   - Reported by: `Trivy`, `osv-scanner`"), out);
        assertTrue(hasLine(out, "   - Why: `raised from HIGH: in CISA KEV since 2021-12-10, used in ransomware"
                + " campaigns`"), out);
    }

    @Test
    void countsTheFindingsOfEachScanner() {
        String out = render(raisedByKev(), code("sqli", Severity.HIGH, false));

        assertTrue(hasLine(out, "- 1 duplicate report merged: the same issue reported by more than one tool is listed once"), out);
        assertTrue(out.contains("- Reported by scanner: `Semgrep OSS` 1, `Trivy` 1, `osv-scanner` 1"
                + " (an issue that several scanners reported counts for each)"), out);
    }

    @Test
    void listsTheOwaspCategoriesThatHaveFindings() {
        RankedFinding sqli = code("sqli", Severity.HIGH, false);
        String label = TextReport.owaspRows(List.of(sqli)).keySet().iterator().next();

        String out = render(sqli);

        assertTrue(hasLine(out, "| Category | Findings |"), out);
        assertTrue(hasLine(out, "| " + label + " | 1 |"), out);
        assertFalse(render(scanned("Test", "other", "no category", "a.java")).contains("OWASP"));
    }

    @Test
    void countsSuppressedFindingsAndListsThemSeparatelyOnlyWhenAsked() {
        RankedFinding active = code("a", Severity.HIGH, false);
        RankedFinding hidden = code("b", Severity.HIGH, true);

        String without = render(ReportContext.withoutIntel(false), active, hidden);
        String with = render(ReportContext.withoutIntel(true), active, hidden);

        assertTrue(hasLine(without, "- 1 more suppressed by the scanner, not listed (use `--include-suppressed`)"), without);
        assertFalse(without.contains("### Suppressed"), without);
        assertTrue(hasLine(with, "- 1 more suppressed by the scanner, listed separately at the end"), with);
        assertTrue(hasLine(with, "### Suppressed by the scanner (1), not ranked"), with);
        assertTrue(with.contains("\n- **HIGH**, score -: `[Semgrep OSS] b`\n"), with);
        assertEquals(1, with.lines().filter(l -> l.startsWith("1. ")).count(), "only the active one is ranked: " + with);
    }

    @Test
    void namesTheVersionOfFixFirstWhenItIsKnown() {
        assertTrue(hasLine(MarkdownReport.render(List.of(), ReportContext.withoutIntel(false), "0.8.0"),
                "- Ranked by fix-first `0.8.0`"));
        assertFalse(render().contains("Ranked by"));
    }

    @Test
    void endsLinesWithNewlineWhateverThePlatformAndWritesUtf8() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new MarkdownReport().write(List.of(scanned("Trivy", "r", "caf\u00e9 \u2603", "a.java")),
                ReportContext.withoutIntel(false), out);

        String text = out.toString(StandardCharsets.UTF_8);
        assertFalse(text.contains("\r"), text);
        assertTrue(text.endsWith("\n"), text);
        assertTrue(text.contains("`caf\u00e9 \u2603`"), text);
    }

    @Test
    void isChosenWithFormatMarkdownInAnyCase() {
        assertTrue(ReportFormat.named("markdown").orElseThrow() instanceof MarkdownReport);
        assertTrue(ReportFormat.named("MarkDown").orElseThrow() instanceof MarkdownReport);
        assertTrue(ReportFormat.named("md").isEmpty());
    }
}
