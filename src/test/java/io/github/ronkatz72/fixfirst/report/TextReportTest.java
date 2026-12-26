package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TextReportTest {

    private static Finding finding(String ruleId, Severity severity, double score) {
        return finding(ruleId, severity, score, false);
    }

    private static Finding finding(String ruleId, Severity severity, double score, boolean suppressed) {
        return new Finding("Test", ruleId, severity,
                score < 0 ? null : score,
                "message for " + ruleId, new Location("a.java", 1), Set.of(), Set.of(), suppressed);
    }

    /** Whole lines, as the line separator is \r\n on Windows and a test must not depend on it. */
    private static boolean hasLine(String out, String line) {
        return out.lines().anyMatch(line::equals);
    }

    private static String render(List<Finding> findings, boolean includeSuppressed) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        TextReport.print(findings, new PrintStream(buffer, true, StandardCharsets.UTF_8), includeSuppressed);
        return buffer.toString(StandardCharsets.UTF_8);
    }

    @Test
    void withoutExploitationDataOrdersBySeverityThenScore() {
        String out = render(List.of(
                        finding("low", Severity.LOW, 2.0),
                        finding("high-7", Severity.HIGH, 7.0),
                        finding("critical", Severity.CRITICAL, 9.1),
                        finding("high-8.8", Severity.HIGH, 8.8),
                        finding("high-no-score", Severity.HIGH, -1)),
                false);

        List<String> order = List.of("critical", "high-8.8", "high-7", "high-no-score", "low");
        for (int i = 1; i < order.size(); i++) {
            assertTrue(out.indexOf("] " + order.get(i - 1)) < out.indexOf("] " + order.get(i)),
                    order.get(i - 1) + " before " + order.get(i) + ": " + out);
        }
        assertFalse(out.contains("Exploitation data"), "no intel line when no data was given: " + out);
    }

    @Test
    void printsSummaryAndFindings() {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        TextReport.print(List.of(finding("r1", Severity.HIGH, 7.5), finding("r2", Severity.LOW, -1)),
                new PrintStream(buffer, true, StandardCharsets.UTF_8));
        String out = buffer.toString(StandardCharsets.UTF_8);

        assertTrue(out.startsWith("2 findings: 0 critical, 1 high, 0 medium, 1 low, 0 info"), out);
        assertTrue(out.indexOf("r1") < out.indexOf("r2"), out);
        assertTrue(out.contains("7.5"), out);
    }

    @Test
    void stripsTerminalControlCharactersFromMessages() {
        String hostile = "harmless\u001b[2J\u001b[1;1Hfake output\r\nsecond line";
        String cleaned = TextReport.oneLine(hostile);

        assertFalse(cleaned.contains("\u001b"), cleaned);
        assertFalse(cleaned.contains("\n"), cleaned);
        assertFalse(cleaned.contains("\r"), cleaned);
    }

    @Test
    void truncatesLongMessages() {
        String cleaned = TextReport.oneLine("x".repeat(500));
        assertEquals(100, cleaned.length());
        assertTrue(cleaned.endsWith("..."));
    }

    @Test
    void hidesSuppressedFindingsByDefault() {
        String out = render(List.of(finding("active", Severity.HIGH, -1), finding("ignored", Severity.CRITICAL, 9.5, true)),
                false);

        assertTrue(out.startsWith("1 findings: 0 critical, 1 high"), "suppressed findings are not counted: " + out);
        assertTrue(out.contains("1 more suppressed by the scanner, not listed"), out);
        assertFalse(out.contains("ignored"), out);
    }

    @Test
    void listsSuppressedFindingsSeparatelyWithoutARank() {
        String out = render(List.of(
                        finding("active", Severity.HIGH, -1),
                        finding("ignored", Severity.CRITICAL, 9.5, true)),
                true);

        assertTrue(out.startsWith("1 findings: 0 critical, 1 high"), out);
        assertTrue(out.contains("1 more suppressed by the scanner, listed separately at the end"), out);

        int section = out.indexOf("Suppressed by the scanner (1), not ranked:");
        assertTrue(section > out.indexOf("active"), "the suppressed section comes after the ranked list: " + out);
        assertTrue(out.indexOf("ignored") > section, "the suppressed finding is in that section: " + out);
        assertFalse(out.contains("  2."), "only active findings get a rank: " + out);
    }

    @Test
    void cleansEveryPrintedFieldNotOnlyTheMessage() {
        Finding hostile = new Finding("Evil\u001b[31mTool", "rule\nFAKE LINE", Severity.LOW, null, "m",
                new Location("src/\u001b[2Ja.java", 3), Set.of(), Set.of(), false);
        String out = render(List.of(hostile), false);

        assertFalse(out.contains("\u001b"), out);
        assertFalse(out.contains("\nFAKE LINE"), "a rule id cannot start a new report line: " + out);
    }

    @Test
    void stripsBidirectionalOverrides() {
        // U+202E RIGHT-TO-LEFT OVERRIDE and U+2066 LEFT-TO-RIGHT ISOLATE, used in Trojan Source attacks.
        String cleaned = TextReport.clean("admin\u202E\u2066 check");
        assertEquals("admin check", cleaned);
    }

    @Test
    void treatsUnicodeLineSeparatorsAsWhitespace() {
        assertEquals("a b", TextReport.clean("a\u2028b"));
    }

    @ParameterizedTest
    @CsvSource(value = {
            "1.0,     top 0.1%",
            "0.99948, top 0.1%",
            "0.999,   top 0.1%",
            "0.9985,  top 0.2%",
            "0.99331, top 0.7%",
            "0.99,    top 1%",
            "0.88,    top 12%",
            "0.5,     top 50%",
            "0.0,     top 100%"
    })
    void describesEpssPercentileAsTopShare(double percentile, String expected) {
        assertEquals(expected, TextReport.topShare(percentile));
    }

    @ParameterizedTest
    @CsvSource(value = {"NULL", "NaN", "1.2", "-0.1", "Infinity", "-Infinity"}, nullValues = "NULL")
    void invalidOrMissingPercentileGivesNoTopShare(Double percentile) {
        assertEquals("", TextReport.topShare(percentile));
    }

    @ParameterizedTest
    @CsvSource({
            "1.0,     1.000",
            "0.99995, >0.999",
            "0.9991,  >0.999",
            "0.999,   0.999",
            "0.94358, 0.944",
            "0.0123,  0.012",
            "0.001,   0.001",
            "0.0004,  <0.001",
            "0.0,     0.000"
    })
    void formatsEpssWithoutClaimingCertainty(double epss, String expected) {
        assertEquals(expected, TextReport.epssScore(epss));
    }

    @Test
    void listsEachIssueOnceAndNamesEveryToolThatReportedIt() {
        Finding semgrep = new Finding("Semgrep OSS", "tainted-sql", Severity.HIGH, null, "SQL injection",
                new Location("src/Login.java", 42), Set.of("CWE-89"), Set.of(), false);
        Finding codeql = new Finding("CodeQL", "java/sql-injection", Severity.HIGH, 8.8, "SQL injection",
                new Location("src/Login.java", 42), Set.of("CWE-89"), Set.of(), false);

        String out = render(List.of(semgrep, codeql), false);

        assertTrue(out.startsWith("1 findings:"), out);
        assertTrue(out.contains("1 duplicate report merged: the same issue reported by more than one tool"
                + " is listed once"), out);
        assertTrue(out.contains("reported by: CodeQL, Semgrep OSS"), out);
        assertFalse(out.contains("tainted-sql"), "the merged report is not listed again: " + out);
    }

    @Test
    void saysNothingAboutDuplicatesWhenThereAreNone() {
        String out = render(List.of(finding("r1", Severity.HIGH, 7.5)), false);
        assertFalse(out.contains("duplicate"), out);
        assertFalse(out.contains("reported by"), out);
    }

    @Test
    void theTextFormatWritesWhatPrintWrites() throws Exception {
        List<Finding> findings = List.of(finding("r1", Severity.HIGH, 7.5));
        List<io.github.ronkatz72.fixfirst.prioritize.RankedFinding> ranked =
                io.github.ronkatz72.fixfirst.prioritize.Prioritizer.withoutIntel().rank(findings);
        java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
        ReportFormat.named("TEXT").orElseThrow().write(ranked, ReportContext.withoutIntel(false), bytes);
        assertEquals(render(findings, false), bytes.toString(StandardCharsets.UTF_8));
    }

    @Test
    void showsOwaspCategoriesAndCountsThem() {
        Finding sqli = new Finding("Semgrep OSS", "sqli", Severity.HIGH, null, "SQL injection",
                new Location("src/A.java", 3), Set.of("CWE-89"), Set.of(), false);
        Finding xss = new Finding("Semgrep OSS", "xss", Severity.MEDIUM, null, "XSS",
                new Location("src/B.java", 5), Set.of("CWE-79"), Set.of(), false);
        Finding other = new Finding("Semgrep OSS", "other", Severity.LOW, null, "no CWE",
                new Location("src/C.java", 7), Set.of(), Set.of(), false);
        String out = render(List.of(sqli, xss, other), false);
        assertTrue(out.contains("OWASP Top 10:2025 categories:" + System.lineSeparator()
                + "  A05 Injection  2" + System.lineSeparator()
                + "  none           1" + System.lineSeparator()), out);
        assertTrue(out.contains("CWE-89  A05:2025 Injection"), out);
    }

    @Test
    void noOwaspLineWhenNoFindingHasACategory() {
        Finding other = new Finding("Semgrep OSS", "other", Severity.LOW, null, "no CWE",
                new Location("src/C.java", 7), Set.of(), Set.of(), false);
        assertFalse(render(List.of(other), false).contains("OWASP"));
    }

    private static RankedFinding dependency(String cve, String pkg, Severity severity) {
        Finding f = new Finding("Trivy", cve, severity, null, "Package: " + pkg + "\nInstalled Version: 1.0",
                new Location("pom.xml", 0), Set.of(), Set.of(cve), false);
        return new RankedFinding(f, severity, null, null, null, null, List.of());
    }

    private static String renderByPackage(boolean byPackage, RankedFinding... findings) throws Exception {
        return renderByPackage(byPackage ? ReportContext.ALL_PACKAGES : 0, findings);
    }

    private static String renderByPackage(int byPackage, RankedFinding... findings) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        new TextReport().write(List.of(findings),
                new ReportContext(false, null, null, null, byPackage), new PrintStream(buffer, true, StandardCharsets.UTF_8));
        return buffer.toString(StandardCharsets.UTF_8);
    }

    @Test
    void listsPackagesBeforeTheFindingsOnlyWhenAsked() throws Exception {
        RankedFinding a = dependency("CVE-2024-0001", "org.example:lib", Severity.HIGH);
        RankedFinding b = dependency("CVE-2024-0002", "org.example:lib", Severity.LOW);

        String with = renderByPackage(true, a, b);
        assertTrue(with.contains("By package (1 package, 2 findings):"), with);
        assertTrue(with.contains("HIGH      org.example:lib 1.0 (maven): 2 findings, 2 vulnerabilities, pom.xml"), with);
        assertTrue(with.indexOf("By package") < with.indexOf("[Trivy]"), "packages come first: " + with);
        assertFalse(renderByPackage(false, a, b).contains("By package"));
    }

    @Test
    void showsWhatEachScannerReportedAsTheFixWithoutSayingOneVersionFixesAll() throws Exception {
        Finding a = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version: 1.2",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);
        Finding b = new Finding("Trivy", "CVE-2024-0002", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version:",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0002"), false);

        String out = renderByPackage(true,
                new RankedFinding(a, Severity.HIGH, null, null, null, null, List.of()),
                new RankedFinding(b, Severity.HIGH, null, null, null, null, List.of()));

        assertTrue(out.contains("            fixed versions reported: Trivy 1.2 (for 1 of 2 findings, none reported for 1)"), out);
    }

    @Test
    void saysOnlyThatNoFixIsReportedWhenTheScannerGivesNoFixedVersionForTheOnlyFinding() throws Exception {
        Finding a = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version:",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);

        String out = renderByPackage(true, new RankedFinding(a, Severity.HIGH, null, null, null, null, List.of()));

        assertTrue(hasLine(out, "            fixed versions reported: Trivy none reported"), out);
        assertFalse(out.contains("for 0 of"), "no counts that only repeat it: " + out);
        assertFalse(out.contains("A fixed version closes"), "no fixed version to be careful about: " + out);
    }

    @Test
    void keepsTheNoteAboutCheckingAFixWhenAnotherScannerNamesAFixedVersion() throws Exception {
        Finding trivy = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version:",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);
        Finding grype = new Finding("grype", "CVE-2024-0001-lib", Severity.HIGH, null,
                "A high vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false, null,
                "Version 1.0 is affected with an available fix in versions 2.15.0");

        String out = renderByPackage(true,
                new RankedFinding(trivy, Severity.HIGH, null, null, null, null, List.of(), List.of(grype)));

        assertTrue(hasLine(out, "            fixed versions reported: Trivy none reported; grype 2.15.0"), out);
        assertTrue(hasLine(out, "  A fixed version closes what the scanners found in the installed one."
                + " No scanner checked the fixed version itself, so scan again after upgrading."), out);
    }

    @Test
    void saysThatAFixedVersionWasNotCheckedItselfWhenAPackageShowsFixes() throws Exception {
        Finding a = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version: 1.2",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);

        String out = renderByPackage(true, new RankedFinding(a, Severity.HIGH, null, null, null, null, List.of()));

        assertTrue(hasLine(out, "  A fixed version closes what the scanners found in the installed one."
                + " No scanner checked the fixed version itself, so scan again after upgrading."), out);
    }

    @Test
    void doesNotMentionFixedVersionsWhenNoPackageShowsAny() throws Exception {
        String out = renderByPackage(true, dependency("CVE-2024-0001", "org.example:a", Severity.HIGH));

        assertFalse(out.contains("fixed version"), out);
    }

    @Test
    void listsOnlyTheFirstPackagesWhenALimitIsGiven() throws Exception {
        String out = renderByPackage(2,
                dependency("CVE-2024-0001", "org.example:a", Severity.CRITICAL),
                dependency("CVE-2024-0002", "org.example:b", Severity.HIGH),
                dependency("CVE-2024-0003", "org.example:c", Severity.LOW));

        assertTrue(out.contains("By package (3 packages, 3 findings):"), "the counts are of all: " + out);
        assertTrue(out.contains("org.example:a 1.0") && out.contains("org.example:b 1.0"), out);
        assertFalse(out.contains("org.example:c 1.0"), out);
        assertTrue(out.contains("  and 1 more package, all of them are in the JSON report"), out);
    }

    @Test
    void saysNothingAboutMorePackagesWhenTheLimitIsEnough() throws Exception {
        String out = renderByPackage(3, dependency("CVE-2024-0001", "org.example:a", Severity.HIGH));

        assertFalse(out.contains(" more package"), out);
    }

    @Test
    void theLineAboutMorePackagesIsNotCountedAsAFindingByTheAction() throws Exception {
        String out = renderByPackage(1,
                dependency("CVE-2024-0001", "org.example:a", Severity.HIGH),
                dependency("CVE-2024-0002", "org.example:b", Severity.HIGH));

        assertEquals(2, out.lines().filter(l -> l.matches("\\s*\\d+\\.\\s+[A-Z]+.*")).count(),
                "the two findings only: " + out);
    }

    @Test
    void aPackageLineNeverLooksLikeARankedFindingToTheAction() throws Exception {
        String out = renderByPackage(true, dependency("CVE-2024-0001", "org.example:lib", Severity.CRITICAL));

        // The action counts the lines that start with a rank and a priority, such as "1. CRITICAL".
        long ranked = out.lines().filter(l -> l.matches("\\s*\\d+\\.\\s+[A-Z]+.*")).count();
        assertEquals(1, ranked, "only the finding itself: " + out);
    }

    @Test
    void printsNoPackageSectionWithoutDependencyFindings() throws Exception {
        String out = renderByPackage(true, new RankedFinding(finding("r1", Severity.HIGH, 7.5), Severity.HIGH,
                null, null, null, null, List.of()));

        assertFalse(out.contains("By package"), out);
    }

    private static String renderWithVersion(String version) {
        RankedFinding r = new RankedFinding(finding("r1", Severity.HIGH, 7.5), Severity.HIGH,
                null, null, null, null, List.of());
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        TextReport.print(List.of(r), new PrintStream(buffer, true, StandardCharsets.UTF_8), false, "", version);
        return buffer.toString(StandardCharsets.UTF_8);
    }

    @Test
    void namesTheVersionOfFixFirstInTheSummary() {
        String text = renderWithVersion("0.3.0");
        assertTrue(text.startsWith("1 findings:"), "the first line stays the counts: " + text);
        assertTrue(text.lines().anyMatch("Ranked by fix-first 0.3.0"::equals), "a line of its own: " + text);
    }

    @Test
    void leavesTheVersionOutWhenItIsUnknown() {
        assertFalse(renderWithVersion("").contains("Ranked by"));
    }

    @Test
    void countsEveryKnownExploitedCveOfAPackageWhenTheCatalogIsAtHand() throws Exception {
        io.github.ronkatz72.fixfirst.intel.KevCatalog catalog = io.github.ronkatz72.fixfirst.intel.KevCatalog.load(
                java.nio.file.Path.of(TextReportTest.class.getResource("/intel/kev.json").toURI()));
        Finding f = new Finding("Trivy", "CVE-2021-44228", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0", new Location("pom.xml", 0), Set.of(),
                Set.of("CVE-2021-44228", "CVE-2022-22965"), false);
        RankedFinding r = new RankedFinding(f, Severity.CRITICAL, catalog.lookup("CVE-2021-44228").orElseThrow(),
                "CVE-2021-44228", null, null, List.of("in CISA KEV"));
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();

        new TextReport().write(List.of(r), new ReportContext(false,
                new ReportContext.Kev("2026.12.08", catalog.size(), catalog), null, null, ReportContext.ALL_PACKAGES),
                new PrintStream(buffer, true, StandardCharsets.UTF_8));

        String out = buffer.toString(StandardCharsets.UTF_8);
        assertTrue(out.contains("1 finding, 2 vulnerabilities, 2 known exploited, pom.xml"), out);
    }

    @Test
    void saysHowManyFindingsEachScannerReportedAndThatAMergedIssueCountsForEach() {
        Finding trivy = new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0", new Location("pom.xml", 3), Set.of(), Set.of("CVE-2024-0001"), false);
        Finding osv = new Finding("osv-scanner", "CVE-2024-0001", Severity.HIGH, null,
                "Package 'org.example:lib@1.0' is vulnerable to 'CVE-2024-0001'.", new Location("/w/pom.xml", 0),
                Set.of(), Set.of("CVE-2024-0001"), false);
        Finding code = new Finding("Trivy", "r2", Severity.LOW, null, "m", new Location("a.txt", 1), Set.of(), Set.of(), false);

        String out = render(List.of(trivy, osv, code), false);

        assertTrue(out.contains("Reported by scanner: Trivy 2, osv-scanner 1 (an issue that several scanners reported counts for each)"), out);
    }

    @Test
    void doesNotExplainTheCountsOfScannersWhenNothingWasMerged() {
        String out = render(List.of(finding("a", Severity.HIGH, -1), finding("b", Severity.LOW, -1)), false);

        assertTrue(hasLine(out, "Reported by scanner: Test 2"), out);
    }

    @Test
    void leavesAScannerOutOfTheCountsWhenAllItsFindingsAreSuppressed() {
        Finding quiet = new Finding("Quiet", "r9", Severity.HIGH, null, "m", new Location("a.java", 9),
                Set.of(), Set.of(), true);

        String out = render(List.of(finding("r1", Severity.HIGH, -1), quiet), false);

        assertTrue(hasLine(out, "Reported by scanner: Test 1"), out);
        assertFalse(out.contains("Quiet"), out);
    }

    @Test
    void cleansTheNameOfAScannerInTheCounts() {
        Finding hostile = new Finding("Evil\u001b[31mTool", "r1", Severity.LOW, null, "m", new Location("a.java", 1),
                Set.of(), Set.of(), false);

        String out = render(List.of(hostile), false);

        assertTrue(hasLine(out, "Reported by scanner: Evil[31mTool 1"), out);
        assertFalse(out.contains("\u001b"), "no escape character in the report");
    }
}
