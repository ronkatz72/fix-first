package io.github.ronkatz72.fixfirst;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FixFirstTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) {
        return FixFirst.run(args,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private static String fixture(String name) throws URISyntaxException {
        return Path.of(FixFirstTest.class.getResource("/sarif/" + name).toURI()).toString();
    }

    @Test
    void byPackageListsAllPackagesAndWithANumberOnlyTheFirst() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--by-package", fixture("trivy.sarif")));
        String all = out.toString(StandardCharsets.UTF_8);
        assertTrue(all.contains("By package (3 packages, 3 findings):"), all);
        assertFalse(all.contains(" more package"), all);

        out.reset();
        assertEquals(FixFirst.EXIT_OK, run("--by-package=2", fixture("trivy.sarif")));
        String two = out.toString(StandardCharsets.UTF_8);
        assertTrue(two.contains("By package (3 packages, 3 findings):"), two);
        assertTrue(two.contains("  and 1 more package, all of them are in the JSON report"), two);
    }

    @Test
    void byPackageNeedsAWholeNumberOfAtLeastOneAndIsGivenOnce() throws Exception {
        for (String bad : new String[] {"--by-package=0", "--by-package=-1", "--by-package=ten", "--by-package=",
                "--by-package=2.5", "--by-package=99999999999"}) {
            err.reset();
            assertEquals(FixFirst.EXIT_USAGE, run(bad, fixture("trivy.sarif")), bad);
            // The error line is cleaned of trailing spaces, so an empty value ends with "was:".
            String message = err.toString(StandardCharsets.UTF_8);
            assertTrue(message.contains("--by-package=N needs a whole number from 1 to 2147483647, was:"), bad);
            assertTrue(message.contains("was: " + bad.substring("--by-package=".length())) || bad.endsWith("="), bad);
        }
        out.reset();
        assertEquals(FixFirst.EXIT_OK, run("--by-package=2147483647", fixture("trivy.sarif")),
                "the largest number is the same as all packages");
        assertFalse(out.toString(StandardCharsets.UTF_8).contains(" more package"));
        err.reset();
        assertEquals(FixFirst.EXIT_USAGE, run("--by-package", "--by-package=3", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("--by-package given more than once"));
    }

    @Test
    void noArgumentsPrintsUsage() {
        assertEquals(FixFirst.EXIT_USAGE, run());
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("Usage"));
    }

    @Test
    void helpExitsCleanly() {
        assertEquals(FixFirst.EXIT_OK, run("--help"));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("Usage"));
    }

    @Test
    void helpWinsWhereverItAppears() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run(fixture("semgrep.sarif"), "-h"));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("Usage"));
    }

    @Test
    void helpWinsOverUnknownOption() {
        assertEquals(FixFirst.EXIT_OK, run("--bogus", "--help"));
    }

    @Test
    void unknownOptionIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--verbose", fixture("semgrep.sarif")));
        String error = err.toString(StandardCharsets.UTF_8);
        assertTrue(error.startsWith("error: unknown option: --verbose"), error);
        assertTrue(out.toString(StandardCharsets.UTF_8).isEmpty(), "no report on a usage error");
    }

    @Test
    void singleDashIsRejected() {
        assertEquals(FixFirst.EXIT_USAGE, run("-"));
    }

    @Test
    void optionsOnlyWithoutFilesIsAUsageError() {
        assertEquals(FixFirst.EXIT_USAGE, run("--"));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("no input files"));
    }

    @Test
    void argumentsAfterDoubleDashAreFiles() {
        // "--help" after "--" is a file name, so this fails on the missing file, not with help.
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("--", "--help"));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("--help"));
    }

    @Test
    void missingFileIsAnInputError() {
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("does-not-exist.sarif"));
        assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error:"));
    }

    @Test
    void oneBadFileAmongGoodOnesStopsTheRunWithoutAPartialReport() throws Exception {
        assertEquals(FixFirst.EXIT_INPUT_ERROR,
                run(fixture("semgrep.sarif"), fixture("broken.sarif"), fixture("trivy.sarif")));
        assertEquals(0, out.size(), "no report from the files that could be read");
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("broken.sarif is not valid JSON"));
    }

    @Test
    void aFailedRunLeavesThePreviousReportInPlace(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Files.writeString(report, "previous report");

        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("--format", "sarif", "--output", report.toString(),
                "--keep-previous", fixture("semgrep.sarif"), fixture("broken.sarif")));

        assertEquals("previous report", Files.readString(report));
        try (var listing = Files.list(dir)) {
            assertEquals(1, listing.count(), "nothing kept or written");
        }
    }

    @Test
    void combinesFindingsFromSeveralScanners() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run(fixture("semgrep.sarif"), fixture("trivy.sarif")));

        String report = out.toString(StandardCharsets.UTF_8);
        assertTrue(report.startsWith("5 findings: 2 critical, 1 high, 2 medium, 0 low, 0 info"), report);
        assertTrue(report.indexOf("CVE-2021-44228") < report.indexOf("jdbc-sqli"),
                "critical dependency finding is listed before the high code finding");
    }

    @Test
    void neverPrintsTheSecretFromAGitleaksSnippet() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--include-suppressed", fixture("gitleaks.sarif")));
        String report = out.toString(StandardCharsets.UTF_8);
        assertTrue(report.contains("generic-api-key"), report);
        assertFalse(report.contains("fixfirst-test-canary"), "secret values must not reach the report: " + report);
    }

    @Test
    void suppressedFindingsAreHiddenUnlessRequested() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run(fixture("checkov.sarif")));
        String hidden = out.toString(StandardCharsets.UTF_8);
        assertFalse(hidden.contains("CKV_AWS_18"), hidden);
        assertTrue(hidden.contains("1 more suppressed by the scanner"), hidden);

        out.reset();
        assertEquals(FixFirst.EXIT_OK, run("--include-suppressed", fixture("checkov.sarif")));
        String shown = out.toString(StandardCharsets.UTF_8);
        assertTrue(shown.indexOf("CKV_AWS_18") > shown.indexOf("Suppressed by the scanner (1)"), shown);
    }

    private static String intel(String name) throws URISyntaxException {
        return Path.of(FixFirstTest.class.getResource("/intel/" + name).toURI()).toString();
    }

    @Test
    void exploitationDataPutsKevFindingsFirst() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--kev", intel("kev.json"), "--epss", intel("epss.csv"),
                fixture("trivy.sarif"), fixture("semgrep.sarif")));
        String report = out.toString(StandardCharsets.UTF_8);

        assertTrue(report.contains("1 known to be exploited (CISA KEV)"), "only Log4Shell of these is in KEV: " + report);
        assertTrue(report.contains("Exploitation data: CISA KEV 2026.12.08 (2 CVEs), EPSS 2026-12-08 (4 CVEs, threshold 0.1)"),
                report);
        assertTrue(report.indexOf("CVE-2021-44228") < report.indexOf("CVE-2022-42889"),
                "Log4Shell (KEV, ransomware) before Text4Shell (same CVSS class, not in KEV): " + report);
        assertTrue(report.contains("why: in CISA KEV since 2021-12-10, used in ransomware campaigns"), report);
        assertTrue(report.contains("EPSS 0.944 (top 0.1%)"), "EPSS shown with its percentile: " + report);
        assertTrue(report.contains("Order within each level: known exploited (KEV) first"), report);
    }

    @Test
    void mergesTheSameVulnerabilityReportedByTwoDependencyScanners() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--kev", intel("kev.json"), "--epss", intel("epss.csv"),
                fixture("trivy.sarif"), fixture("osv-scanner.sarif")));
        String report = out.toString(StandardCharsets.UTF_8);

        // Log4Shell and Text4Shell match in both files; reactor-netty does not, because OSV-Scanner
        // reports a different version (1.1.11 against Trivy's 1.1.12).
        assertTrue(report.startsWith("4 findings:"), report);
        assertTrue(report.contains("2 duplicate reports merged"), report);
        assertEquals(1, count(report, "CVE-2021-44228  KEV"), "Log4Shell listed once: " + report);
        assertEquals(2, count(report, "reported by: Trivy, osv-scanner"), report);
        assertEquals(2, count(report, "CVE-2023-34062  EPSS"), "different versions stay apart: " + report);
    }

    @Test
    void mergesThreeDependencyScannersAndKeepsAVersionMismatchApart() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run(fixture("trivy.sarif"), fixture("osv-scanner.sarif"),
                fixture("grype.sarif")));
        String report = out.toString(StandardCharsets.UTF_8);

        // Log4Shell: all three agree. Text4Shell: Grype reports version 1.10.0, so only Trivy
        // and OSV-Scanner merge and Grype's report stays on its own.
        List<String> reportedBy = report.lines().filter(l -> l.contains("reported by:")).toList();
        assertEquals(2, reportedBy.size(), report);
        assertEquals(1, reportedBy.stream()
                .filter(l -> l.contains("Trivy") && l.contains("osv-scanner") && l.contains("grype")).count(), report);
        assertEquals(1, reportedBy.stream().filter(l -> !l.contains("grype")).count(), report);
        assertTrue(report.contains("3 duplicate reports merged"), report);
        assertTrue(report.startsWith("5 findings:"), report);
    }

    @Test
    void writesJsonToStandardOutput() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--kev", intel("kev.json"),
                fixture("trivy.sarif"), fixture("osv-scanner.sarif")));
        JsonNode root = new ObjectMapper().readTree(out.toByteArray());
        assertEquals("fix-first/1", root.get("format").asText());
        assertEquals(4, root.get("findings").size());
        assertEquals("2026.12.08", root.get("intel").get("kev").get("version").asText());
        assertTrue(root.get("intel").get("epss").isNull());
        assertEquals("", err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void runOptionsAddARunPartToTheJsonReportAndNothingElseChanges() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", fixture("trivy.sarif")));
        String plain = out.toString(StandardCharsets.UTF_8);
        assertFalse(new ObjectMapper().readTree(plain).has("run"));

        out.reset();
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--run-date", "2026-12-26", "--run-id=run-7",
                "--commit-sha", "3bc246f2fc5c0123456789abcdef0123456789ab", fixture("trivy.sarif")));
        JsonNode root = new ObjectMapper().readTree(out.toByteArray());
        assertEquals("2026-12-26", root.get("run").get("date").asText());
        assertEquals("run-7", root.get("run").get("id").asText());
        com.fasterxml.jackson.databind.node.ObjectNode without = root.deepCopy();
        without.remove("run");
        assertEquals(new ObjectMapper().readTree(plain), without, "everything but the run part is as before");
    }

    private static String sarifOfARun(String toolName, String runBody) {
        return "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"" + toolName
                + "\",\"rules\":[]}}," + runBody + "}]}";
    }

    @Test
    void anEmptyScanFromAScannerThatSaysNothingAboutItsRunIsReportedAsZeroResultsAndNothingMore(@TempDir Path dir)
            throws Exception {
        Path empty = dir.resolve("empty.sarif");
        Files.writeString(empty, sarifOfARun("Scanner A", "\"results\":[]"));

        assertEquals(FixFirst.EXIT_OK, run("--format", "json", empty.toString()));
        JsonNode coverage = new ObjectMapper().readTree(out.toByteArray()).get("coverage");

        assertEquals(1, coverage.size());
        assertEquals("Scanner A", coverage.get(0).get("tool").asText());
        assertEquals(0, coverage.get(0).get("results").asInt());
        assertTrue(coverage.get(0).get("executionSuccessful").isNull());
        assertTrue(coverage.get(0).get("artifacts").isNull());
        assertEquals("", err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void aRunThatSaysItDidNotSucceedIsWarnedAboutNamingTheFileAndTheRunStillPasses(@TempDir Path dir)
            throws Exception {
        Path failed = dir.resolve("failed.sarif");
        Files.writeString(failed, sarifOfARun("Scanner F",
                "\"results\":[],\"invocations\":[{\"executionSuccessful\":false}]"));

        assertEquals(FixFirst.EXIT_OK, run(failed.toString()));

        String warnings = err.toString(StandardCharsets.UTF_8);
        assertTrue(warnings.contains("warning: " + failed + ": Scanner F reports that its run did not succeed"), warnings);
        assertTrue(out.toString(StandardCharsets.UTF_8).lines()
                .anyMatch(l -> l.startsWith("Scanner run: Scanner F, status failed, 0 results")));
    }

    @Test
    void theWarningForARunThatFailedAlsoSaysHowManyErrorsItListed(@TempDir Path dir) throws Exception {
        Path failed = dir.resolve("failed.sarif");
        Files.writeString(failed, sarifOfARun("Scanner F", "\"results\":[],\"invocations\":[{"
                + "\"executionSuccessful\":false,\"toolExecutionNotifications\":[{\"level\":\"error\"}]}]"));

        assertEquals(FixFirst.EXIT_OK, run(failed.toString()));

        String warnings = err.toString(StandardCharsets.UTF_8);
        assertTrue(warnings.contains("Scanner F reports that its run did not succeed and had 1 error, so its"), warnings);
    }

    @Test
    void aRunThatSucceededButListsErrorsIsWarnedAboutTheErrors(@TempDir Path dir) throws Exception {
        Path noisy = dir.resolve("noisy.sarif");
        Files.writeString(noisy, sarifOfARun("Scanner G", "\"results\":[],\"invocations\":[{"
                + "\"executionSuccessful\":true,\"toolExecutionNotifications\":[{\"level\":\"error\"},"
                + "{\"level\":\"error\"}]}]"));

        assertEquals(FixFirst.EXIT_OK, run(noisy.toString()));

        String warnings = err.toString(StandardCharsets.UTF_8);
        assertTrue(warnings.contains("Scanner G reports that its run had 2 errors, so its"), warnings);
    }

    @Test
    void theEarlierReportOfFixFirstAmongTheInputIsNotAScannerRun(@TempDir Path dir) throws Exception {
        Path earlier = dir.resolve("earlier.sarif");
        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--output", earlier.toString(), fixture("trivy.sarif")));
        out.reset();
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--format", "json", earlier.toString(), fixture("trivy.sarif")));
        JsonNode coverage = new ObjectMapper().readTree(out.toByteArray()).get("coverage");

        assertEquals(1, coverage.size());
        assertEquals("Trivy", coverage.get(0).get("tool").asText());
    }

    @Test
    void aJsonReportWithCoverageWorksAsABaselineForTheNextRun(@TempDir Path dir) throws Exception {
        Path baseline = dir.resolve("baseline.json");
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--output", baseline.toString(), fixture("trivy.sarif")));
        out.reset();
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline.toString(), "--fail-on-new", "info",
                fixture("trivy.sarif")));
        assertEquals("", err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void anInvalidRunValueIsAUsageErrorThatNamesTheOptionAndWritesNoReport() throws Exception {
        for (String[] bad : new String[][] {{"--run-date=tomorrow"}, {"--run-id=has space"},
                {"--commit-sha=main"}, {"--run-id", "x".repeat(65)}}) {
            out.reset();
            err.reset();
            String[] args = new String[bad.length + 1];
            System.arraycopy(bad, 0, args, 0, bad.length);
            args[bad.length] = fixture("trivy.sarif");
            assertEquals(FixFirst.EXIT_USAGE, run(args), String.join(" ", bad));
            assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error: --"), err.toString(StandardCharsets.UTF_8));
            assertEquals("", out.toString(StandardCharsets.UTF_8), "no report on a usage error");
        }
    }

    @Test
    void aRunOptionGivenTwiceOrWithoutAValueIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--run-id", "a", "--run-id", "b", fixture("trivy.sarif")));
        err.reset();
        assertEquals(FixFirst.EXIT_USAGE, run("--run-date", "--format", "json", fixture("trivy.sarif")));
    }

    @Test
    void helpDescribesTheRunOptions() {
        assertEquals(FixFirst.EXIT_OK, run("--help"));
        String help = out.toString(StandardCharsets.UTF_8);
        assertTrue(help.contains("--run-date VALUE"), help);
        assertTrue(help.contains("--run-id TEXT"), help);
        assertTrue(help.contains("--commit-sha SHA"), help);
    }

    @Test
    void aReportWithARunPartWorksAsABaselineForTheNextRun(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("first.json");
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--output", report.toString(),
                "--run-id", "run-1", fixture("trivy.sarif")));
        assertTrue(new ObjectMapper().readTree(report.toFile()).has("run"));
        out.reset();
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--baseline", report.toString(),
                "--run-id", "run-2", fixture("trivy.sarif")));
        JsonNode root = new ObjectMapper().readTree(out.toByteArray());
        assertEquals(0, root.get("summary").get("baseline").get("new").asInt());
        assertEquals("run-2", root.get("run").get("id").asText());
    }

    @Test
    void writesSarifToAFile(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        assertEquals(FixFirst.EXIT_OK, run("--format=SARIF", "--output", report.toString(),
                fixture("semgrep.sarif"), fixture("trivy.sarif")));
        assertEquals(0, out.size(), "nothing on standard output when writing to a file");

        JsonNode root = new ObjectMapper().readTree(Files.readAllBytes(report));
        assertEquals("fix-first", root.get("runs").get(0).get("tool").get("driver").get("name").asText());
    }

    @Test
    void aGlobThatMatchesTheEarlierReportGivesTheSameResult(@TempDir Path dir) throws Exception {
        // "fix-first --format sarif --output fix-first.sarif *.sarif", run twice: the second
        // run's glob also matches fix-first.sarif, which is skipped as input and replaced.
        Path report = dir.resolve("fix-first.sarif");
        Path gitleaks = Files.copy(Path.of(fixture("gitleaks.sarif")), dir.resolve("gitleaks.sarif"));
        Path trivy = Files.copy(Path.of(fixture("trivy.sarif")), dir.resolve("trivy.sarif"));

        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--output", report.toString(),
                gitleaks.toString(), trivy.toString()));
        String once = Files.readString(report, StandardCharsets.UTF_8);
        assertEquals("", err.toString(StandardCharsets.UTF_8));

        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--output", report.toString(),
                report.toString(), gitleaks.toString(), trivy.toString()));
        assertEquals(once, Files.readString(report, StandardCharsets.UTF_8));
        String warning = err.toString(StandardCharsets.UTF_8);
        assertTrue(warning.startsWith("warning: skipped " + report + ": a fix-first report, not scanner output"),
                warning);
    }

    @Test
    void refusesToWriteTheReportOverAScannerFile(@TempDir Path dir) throws Exception {
        Path scan = Files.copy(Path.of(fixture("trivy.sarif")), dir.resolve("trivy.sarif"));
        String before = Files.readString(scan, StandardCharsets.UTF_8);

        // The same file through another path: still refused.
        assertEquals(FixFirst.EXIT_USAGE, run("--output", dir.resolve(".").resolve("trivy.sarif").toString(),
                scan.toString()));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .startsWith("error: --output must not be one of the scanner files"));
        assertEquals(before, Files.readString(scan, StandardCharsets.UTF_8));
    }

    @Test
    void keepPreviousRenamesTheOldReportBeforeWritingTheNewOne(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Files.writeString(report, "old report");
        FileTime written = FileTime.from(java.time.Instant.parse("2026-12-09T08:30:15Z"));
        Files.setLastModifiedTime(report, written);

        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--output", report.toString(), "--keep-previous",
                fixture("trivy.sarif")));

        String stamp = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH-mm-ss")
                .withZone(ZoneId.systemDefault()).format(written.toInstant());
        Path kept = dir.resolve("fix-first.sarif." + stamp);
        assertEquals("old report", Files.readString(kept));
        assertTrue(Files.readString(report).contains("\"fix-first\""), "the new report is in place");
        assertEquals("note: kept the previous report as " + kept + System.lineSeparator(),
                err.toString(StandardCharsets.UTF_8));
        assertEquals(0, out.size());
    }

    @Test
    void keepPreviousNeverOverwritesAnEarlierCopy(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("r.json");
        FileTime written = FileTime.from(java.time.Instant.parse("2026-12-09T08:30:15Z"));
        Files.writeString(report, "first");
        Files.setLastModifiedTime(report, written);
        Path first = FixFirst.keepPrevious(report).orElseThrow();
        Files.writeString(report, "second");
        Files.setLastModifiedTime(report, written);
        Path second = FixFirst.keepPrevious(report).orElseThrow();

        assertEquals(first.getFileName() + "-2", second.getFileName().toString());
        assertEquals("first", Files.readString(first));
        assertEquals("second", Files.readString(second));
        assertFalse(Files.exists(report));
    }

    @Test
    void keepPreviousWithoutAnOldReportJustWrites(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("r.txt");
        assertEquals(FixFirst.EXIT_OK, run("--output", report.toString(), "--keep-previous", fixture("trivy.sarif")));
        assertTrue(Files.exists(report));
        try (var listing = Files.list(dir)) {
            assertEquals(1, listing.count());
        }
        assertEquals("", err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void keepPreviousNeedsOutput() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--keep-previous", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error: --keep-previous needs --output"));
    }

    @Test
    void formatMarkdownWritesTheReportAsMarkdownAndByPackageAddsTheTable() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--format", "markdown", "--by-package=2", fixture("trivy.sarif")));

        String md = out.toString(StandardCharsets.UTF_8);
        assertTrue(md.startsWith("## fix-first\n\n- **3 findings:**"), md);
        assertTrue(md.contains("\n### By package\n\n3 packages, 3 findings\n"), md);
        assertTrue(md.contains("\nand 1 more package, all of them are in the JSON report\n"), md);
        assertTrue(md.contains("\n### Findings\n\n1. **"), md);
        assertEquals("", err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void formatMarkdownMarksEachFindingWithWhatTheBaselineSaysAboutIt(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, fixture("trivy.sarif"));
        out.reset();

        assertEquals(FixFirst.EXIT_OK, run("--format", "markdown", "--baseline", baseline,
                fixture("trivy.sarif"), fixture("gitleaks.sarif")));

        String md = out.toString(StandardCharsets.UTF_8);
        assertTrue(md.contains("- Compared with a baseline of 3 findings: 2 new, 0 disclosed, 0 raised,"
                + " 0 lowered, 3 unchanged, 0 fixed\n"), md);
        assertEquals(3, md.lines().filter(l -> l.equals("   - State: **unchanged**")).count(), md);
        assertEquals(2, md.lines().filter(l -> l.equals("   - State: **new**")).count(), md);
    }

    @Test
    void anUnknownFormatIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--format", "xml", fixture("semgrep.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .startsWith("error: --format must be text, json, markdown or sarif, was: xml"));
    }

    @Test
    void anOutputThatCannotBeWrittenIsAnOutputError(@TempDir Path dir) throws Exception {
        assertEquals(FixFirst.EXIT_OUTPUT_ERROR, run("--output", dir.toString(), fixture("semgrep.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error: cannot write "));
    }

    @Test
    void helpDescribesTheOutputOptions() {
        assertEquals(FixFirst.EXIT_OK, run("--help"));
        String help = out.toString(StandardCharsets.UTF_8);
        assertTrue(help.contains("--format FORMAT"), help);
        assertTrue(help.contains("--output FILE"), help);
    }

    private static int count(String text, String part) {
        int n = 0;
        for (int i = text.indexOf(part); i >= 0; i = text.indexOf(part, i + 1)) {
            n++;
        }
        return n;
    }

    @Test
    void acceptsOptionValuesWithEqualsSign() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--kev=" + intel("kev.json"), "--epss-threshold=0.5", fixture("trivy.sarif")));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("CISA KEV"));
    }

    @Test
    void missingOptionValueIsAUsageError() {
        assertEquals(FixFirst.EXIT_USAGE, run("--kev"));
        assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error: missing value for --kev"));
    }

    @Test
    void invalidThresholdIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--epss-threshold", "1.5", fixture("trivy.sarif")));
        assertEquals(FixFirst.EXIT_USAGE, run("--epss-threshold", "NaN", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("must be a number from 0 to 1"));
    }

    @Test
    void wrongDataFileIsAnInputError() throws Exception {
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("--epss", fixture("trivy.sarif"), fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("is not an EPSS file"));
    }

    @Test
    void withoutDataFilesThereIsNoExploitationLine() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run(fixture("trivy.sarif")));
        assertFalse(out.toString(StandardCharsets.UTF_8).contains("Exploitation data"));
    }

    @Test
    void optionInPlaceOfAValueIsAMissingValue() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--kev", "--epss", intel("epss.csv"), fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error: missing value for --kev"));
    }

    @Test
    void valueStartingWithDashCanBeGivenWithEquals() {
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("--kev=-odd-name.json", "x.sarif"));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("-odd-name.json"),
                "the value is used as a file name, not rejected as an option");
    }

    @Test
    void repeatedValueOptionIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE,
                run("--kev", intel("kev.json"), "--kev=" + intel("kev.json"), fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).startsWith("error: --kev given more than once"));
    }

    @Test
    void helpWinsOverAnInvalidValueAndRunsNothing() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--epss-threshold", "bad", "--help", fixture("trivy.sarif")));
        String output = out.toString(StandardCharsets.UTF_8);
        assertTrue(output.startsWith("Usage"), output);
        assertFalse(output.contains("findings:"), "no report summary is produced when help is shown: " + output);
    }

    @Test
    void errorMessagesAreCleanedOfControlCharacters() {
        assertEquals(FixFirst.EXIT_USAGE, run("--bad\u001b[2Joption"));
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("missing\u001b[31m\nFAKE.sarif"));
        String errors = err.toString(StandardCharsets.UTF_8);

        assertFalse(errors.contains("\u001b"), errors);
        assertFalse(errors.contains("\nFAKE"), "a file name cannot start a new line: " + errors);
        assertTrue(errors.contains("unknown option: --bad[2Joption"), errors);
    }

    @Test
    void parserErrorsQuotingFileContentAreCleaned(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("evil.sarif");
        Files.writeString(file, "{\"runs\": [\u001b[2J");
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run(file.toString()));
        assertFalse(err.toString(StandardCharsets.UTF_8).contains("\u001b"));
    }

    /** One Trivy-style result for a CVE, at the given SARIF level, optionally suppressed. */
    private static String oneResult(Path dir, String cve, String level, boolean suppressed) throws Exception {
        String suppression = suppressed ? ", \"suppressions\": [{\"kind\": \"inSource\"}]" : "";
        Path file = dir.resolve(cve + (suppressed ? "-suppressed" : "") + ".sarif");
        Files.writeString(file, """
                {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy", "rules": []}},
                  "results": [{"ruleId": "%s", "level": "%s", "message": {"text": "%s in a test"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": "pom.xml"},
                      "region": {"startLine": 1}}}]%s}]}]}
                """.formatted(cve, level, cve, suppression));
        return file.toString();
    }

    @Test
    void aRunComparedWithItsOwnReportHasNothingNew(@TempDir Path dir) throws Exception {
        String baseline = dir.resolve("baseline.json").toString();
        String[] scans = {fixture("semgrep.sarif"), fixture("trivy.sarif"), fixture("gitleaks.sarif")};
        assertEquals(FixFirst.EXIT_OK,
                run("--format", "json", "--output", baseline, scans[0], scans[1], scans[2]));

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, scans[0], scans[1], scans[2]));
        String report = out.toString(StandardCharsets.UTF_8);
        assertTrue(report.contains(": 0 new, 0 disclosed, "), report);
    }

    private String baselineOf(Path dir, String... scans) throws Exception {
        String baseline = dir.resolve("baseline.json").toString();
        String[] args = new String[scans.length + 3];
        args[0] = "--format";
        args[1] = "json";
        args[2] = "--output=" + baseline;
        System.arraycopy(scans, 0, args, 3, scans.length);
        assertEquals(FixFirst.EXIT_OK, run(args));
        return baseline;
    }

    @Test
    void failOnNewExitsWithFiveWhenAScanAddsAFinding(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, fixture("trivy.sarif"));

        assertEquals(FixFirst.EXIT_FAIL_ON, run("--baseline", baseline, "--fail-on-new", "info",
                fixture("trivy.sarif"), fixture("gitleaks.sarif")));
        String reason = err.toString(StandardCharsets.UTF_8);
        assertTrue(reason.contains("failing: ") && reason.contains(" at info or above (--fail-on-new info)"), reason);
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("Compared with a baseline of"),
                "the report is written before the run fails");
    }

    /** A Trivy scan of one invented package with the given CVEs, all high. */
    private static String scanOfLibrary(Path dir, String name, String... cves) throws Exception {
        StringBuilder rules = new StringBuilder();
        StringBuilder results = new StringBuilder();
        for (String cve : cves) {
            String separator = rules.isEmpty() ? "" : ",";
            rules.append(separator).append("{\"id\":\"").append(cve).append("\",\"properties\":")
                    .append("{\"security-severity\":\"7.5\",\"tags\":[\"HIGH\"]}}");
            results.append(separator).append("{\"ruleId\":\"").append(cve).append("\",\"level\":\"error\",")
                    .append("\"message\":{\"text\":\"Package: org.example:lib\\nInstalled Version: 1.0\\n")
                    .append("Vulnerability ").append(cve).append("\\nSeverity: HIGH\"},")
                    .append("\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"pom.xml\"},")
                    .append("\"region\":{\"startLine\":1}}}]}");
        }
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Trivy\",\"rules\":["
                + rules + "]}},\"results\":[" + results + "]}]}";
        return Files.writeString(dir.resolve(name), sarif).toString();
    }

    @Test
    void aNewAdvisoryForAPackageThatWasThereIsDisclosedAndFailOnRaisedFailsTheBuild(@TempDir Path dir)
            throws Exception {
        String before = scanOfLibrary(dir, "before.sarif", "CVE-2030-0001");
        String after = scanOfLibrary(dir, "after.sarif", "CVE-2030-0001", "CVE-2030-0002");
        String baseline = baselineOf(dir, before);
        out.reset();

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-new", "info", after),
                "the package is not new, so --fail-on-new has nothing to fail on");
        assertTrue(out.toString(StandardCharsets.UTF_8).contains(": 0 new, 1 disclosed,"),
                out.toString(StandardCharsets.UTF_8));
        out.reset();
        err.reset();

        assertEquals(FixFirst.EXIT_FAIL_ON, run("--baseline", baseline, "--fail-on-raised", "high", after));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("failing: 1 disclosed or raised finding at high or above (--fail-on-raised high)"),
                err.toString(StandardCharsets.UTF_8));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("Compared with a baseline of"),
                "the report is written before the run fails");
    }

    private static final String CRITICAL_PAIR = """
            {"exceptions": [
              {"cve": "CVE-2021-44228", "package": "org.apache.logging.log4j:log4j-core",
               "reason": "Not reachable.", "approvedBy": "A. Name", "expires": "2027-03-31", "ticket": "SEC-1"},
              {"cve": "CVE-2022-42889", "package": "org.apache.commons:commons-text",
               "reason": "Not used.", "approvedBy": "A. Name", "expires": "2027-03-31"}
            ]}
            """;

    private String exceptionsFile(Path dir, String json) throws Exception {
        return Files.writeString(dir.resolve("exceptions.json"), json, StandardCharsets.UTF_8).toString();
    }

    @Test
    void exceptionsNeedARunDateBecauseFixFirstDoesNotReadTheClock(@TempDir Path dir) throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--exceptions", exceptionsFile(dir, CRITICAL_PAIR),
                fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("--exceptions needs --run-date, because fix-first does not read the clock"),
                err.toString(StandardCharsets.UTF_8));
        err.reset();
        assertEquals(FixFirst.EXIT_USAGE, run("--exceptions", exceptionsFile(dir, CRITICAL_PAIR),
                "--run-id", "build-7", fixture("trivy.sarif")), "a run id alone is not the date");
    }

    @Test
    void failOnCountsEveryCriticalFindingUntilExceptionsAcceptThem(@TempDir Path dir) throws Exception {
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "critical", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("failing: 2 findings"),
                err.toString(StandardCharsets.UTF_8));
        out.reset();
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--fail-on", "critical", "--run-date", "2027-03-31",
                "--exceptions", exceptionsFile(dir, CRITICAL_PAIR), fixture("trivy.sarif")),
                "an exception applies through the day it expires");
        assertFalse(err.toString(StandardCharsets.UTF_8).contains("failing"), err.toString(StandardCharsets.UTF_8));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains(
                "note: 2 findings are accepted by exceptions and do not count for the failure options"),
                err.toString(StandardCharsets.UTF_8));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("CVE-2021-44228"),
                "an accepted finding stays in the report");
    }

    @Test
    void theFailureNamesTheFindingsThatStopTheBuildAndNotTheAcceptedOnes(@TempDir Path dir) throws Exception {
        String onlyLog4j = """
                {"exceptions": [{"cve": "CVE-2021-44228", "package": "org.apache.logging.log4j:log4j-core",
                  "reason": "Not reachable.", "approvedBy": "A. Name", "expires": "2027-03-31"}]}
                """;
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "critical", "--run-date", "2027-01-01",
                "--exceptions", exceptionsFile(dir, onlyLog4j), fixture("trivy.sarif")));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertTrue(messages.contains("failing: 1 finding at critical (--fail-on critical)"), messages);
        assertTrue(messages.contains("  2. CRITICAL CVE-2022-42889, pom.xml:1"),
                "numbered as in the report, where the accepted finding is number 1: " + messages);
        assertFalse(messages.contains("CRITICAL CVE-2021-44228"), "the accepted finding is not named: " + messages);
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("  2. CRITICAL  9.8  [Trivy] CVE-2022-42889"),
                "the same number in the report");
    }

    @Test
    void theFailureNamesAtMostTenFindingsAndSaysHowManyMoreThereAre(@TempDir Path dir) throws Exception {
        String[] cves = new String[13];
        for (int i = 0; i < cves.length; i++) {
            cves[i] = "CVE-2030-" + String.format("%04d", i + 1);
        }
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "high", scanOfLibrary(dir, "many.sarif", cves)));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertTrue(messages.contains("failing: 13 findings at high or above"), messages);
        assertEquals(10, messages.lines().filter(l -> l.matches("  [0-9]+\\. HIGH CVE-2030-[0-9]{4}, pom.xml:1")).count(),
                messages);
        assertTrue(messages.contains("  and 3 more, in the report"), messages);
    }

    @Test
    void failOnNewAndFailOnRaisedNameTheirFindingsToo(@TempDir Path dir) throws Exception {
        String before = baselineOf(dir, scanOfLibrary(dir, "before.sarif", "CVE-2030-0001"));
        String after = scanOfLibrary(dir, "after.sarif", "CVE-2030-0001", "CVE-2030-0002");
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--baseline", before, "--fail-on-raised", "high", after));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertTrue(messages.contains("failing: 1 disclosed or raised finding at high or above"), messages);
        assertTrue(messages.contains("CVE-2030-0002, pom.xml:1"), messages);
        assertFalse(messages.contains("CVE-2030-0001, pom.xml"), "the finding that was already there is not named");
    }

    @Test
    void theRunCountsTheExceptionsThatEndSoonAndTheNumberOfDaysCanBeChosen(@TempDir Path dir) throws Exception {
        String file = exceptionsFile(dir, """
                {"exceptions": [
                  {"cve": "CVE-2021-44228", "package": "org.apache.logging.log4j:log4j-core",
                   "reason": "Not reachable.", "approvedBy": "A. Name", "expires": "2027-01-10"},
                  {"cve": "CVE-2022-42889", "package": "org.apache.commons:commons-text",
                   "reason": "Not used.", "approvedBy": "A. Name", "expires": "2027-01-15"},
                  {"cve": "CVE-2023-34062", "package": "io.projectreactor.netty:reactor-netty-http",
                   "reason": "Internal.", "approvedBy": "A. Name", "expires": "2027-06-30"},
                  {"cve": "CVE-2020-0001", "package": "*",
                   "reason": "Old.", "approvedBy": "A. Name", "expires": "2026-12-31"}
                ]}
                """);
        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-01-01", "--exceptions", file, fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("note: 2 exceptions expire within 14 days, the first on 2027-01-10"),
                "14 days reaches the 15th; the one that already ended and the one in June are not counted: "
                        + err.toString(StandardCharsets.UTF_8));
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-01-01", "--exceptions", file,
                "--exceptions-soon", "9", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("note: 1 exception expires within 9 days, on 2027-01-10"), err.toString(StandardCharsets.UTF_8));
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-01-01", "--exceptions", file,
                "--exceptions-soon", "8", fixture("trivy.sarif")));
        assertFalse(err.toString(StandardCharsets.UTF_8).contains("expire within"), err.toString(StandardCharsets.UTF_8));
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-01-10", "--exceptions", file,
                "--exceptions-soon", "0", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("note: 1 exception expires within 0 days, on 2027-01-10"),
                "an exception applies through the day it expires: " + err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void theNoteNamesTheEarliestEndDateWhateverTheOrderOfTheFile(@TempDir Path dir) throws Exception {
        String file = exceptionsFile(dir, """
                {"exceptions": [
                  {"cve": "CVE-2021-44228", "package": "a", "reason": "r", "approvedBy": "A. Name", "expires": "2027-01-10"},
                  {"cve": "CVE-2022-42889", "package": "b", "reason": "r", "approvedBy": "A. Name", "expires": "2027-01-06"},
                  {"cve": "CVE-2023-34062", "package": "c", "reason": "r", "approvedBy": "A. Name", "expires": "2027-01-08"}
                ]}
                """);
        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-01-01", "--exceptions", file, fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("note: 3 exceptions expire within 14 days, the first on 2027-01-06"),
                err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void exceptionsSoonNeedsTheExceptionsFileAndAWholeNumberOfDays(@TempDir Path dir) throws Exception {
        String file = exceptionsFile(dir, CRITICAL_PAIR);
        assertEquals(FixFirst.EXIT_USAGE, run("--exceptions-soon", "7", fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("--exceptions-soon needs --exceptions"),
                err.toString(StandardCharsets.UTF_8));
        for (String bad : new String[] {"1.5", "seven", "3651"}) {
            err.reset();
            assertEquals(FixFirst.EXIT_USAGE, run("--run-date", "2027-01-01", "--exceptions", file,
                    "--exceptions-soon", bad, fixture("trivy.sarif")), bad);
            assertTrue(err.toString(StandardCharsets.UTF_8).contains("--exceptions-soon must be a whole number of days"
                    + " from 0 to 3650, was: " + bad), err.toString(StandardCharsets.UTF_8));
        }
        err.reset();
        assertEquals(FixFirst.EXIT_USAGE, run("--run-date", "2027-01-01", "--exceptions", file,
                "--exceptions-soon", "-1", fixture("trivy.sarif")), "a negative number is a usage error too");
    }

    @Test
    void theDayAfterAnExceptionExpiresItsFindingCountsAgainAndTheRunSaysSo(@TempDir Path dir) throws Exception {
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "critical", "--run-date", "2027-04-01",
                "--exceptions", exceptionsFile(dir, CRITICAL_PAIR), fixture("trivy.sarif")));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertTrue(messages.contains("warning: 2 findings have an exception that has expired, so they count again"),
                messages);
        assertTrue(messages.contains("failing: 2 findings"), messages);
    }

    @Test
    void aRunDateWithATimeIsReducedToItsUtcDayForTheExpiry(@TempDir Path dir) throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--fail-on", "critical", "--run-date", "2027-03-31T23:59:59Z",
                "--exceptions", exceptionsFile(dir, CRITICAL_PAIR), fixture("trivy.sarif")));
        err.reset();
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "critical", "--run-date", "2027-04-01T00:00:00Z",
                "--exceptions", exceptionsFile(dir, CRITICAL_PAIR), fixture("trivy.sarif")));
    }

    @Test
    void anAcceptedFindingDoesNotCountForFailOnNewOrFailOnRaised(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, scanOfLibrary(dir, "before.sarif", "CVE-2030-0001"));
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--baseline", baseline, "--fail-on-new", "critical",
                fixture("trivy.sarif")));
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-new", "critical",
                "--run-date", "2027-03-31", "--exceptions", exceptionsFile(dir, CRITICAL_PAIR),
                fixture("trivy.sarif")));

        String after = scanOfLibrary(dir, "after.sarif", "CVE-2030-0001", "CVE-2030-0002");
        err.reset();
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--baseline", baseline, "--fail-on-raised", "high", after));
        String accept = """
                {"exceptions": [{"cve": "CVE-2030-0002", "package": "org.example:lib",
                  "reason": "Not reachable.", "approvedBy": "A. Name", "expires": "2027-03-31"}]}
                """;
        err.reset();
        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-raised", "high",
                "--run-date", "2027-03-31", "--exceptions", exceptionsFile(dir, accept), after));
    }

    @Test
    void anExceptionThatMatchesNothingIsWarnedAboutAndTheRunStillPasses(@TempDir Path dir) throws Exception {
        String stale = """
                {"exceptions": [{"cve": "CVE-2099-0001", "package": "*", "reason": "Fixed since.",
                  "approvedBy": "A. Name", "expires": "2027-03-31"}]}
                """;
        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-03-31",
                "--exceptions", exceptionsFile(dir, stale), fixture("trivy.sarif")));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertTrue(messages.contains("warning: an exception matches no finding: cve CVE-2099-0001, package *"
                + " (expires 2027-03-31)"), messages);
    }

    @Test
    void anExceptionForOneOfTwoCvesOfAFindingIsWarnedAboutAndTheFindingStillFailsTheBuild(@TempDir Path dir)
            throws Exception {
        String scan = Files.writeString(dir.resolve("two.sarif"), """
                {"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"GHSA-aaaa-bbbb-cccc",
                "properties":{"security-severity":"7.5","tags":["HIGH","CVE-2030-0001","CVE-2030-0002"]}}]}},
                "results":[{"ruleId":"GHSA-aaaa-bbbb-cccc","level":"error","message":{"text":
                "Package: org.example:lib\\nInstalled Version: 1.0\\nSeverity: HIGH"},
                "locations":[{"physicalLocation":{"artifactLocation":{"uri":"pom.xml"},
                "region":{"startLine":1}}}]}]}]}
                """).toString();
        String one = """
                {"exceptions": [{"cve": "CVE-2030-0001", "package": "org.example:lib", "reason": "Not reachable.",
                  "approvedBy": "A. Name", "expires": "2027-03-31"}]}
                """;
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "high", "--run-date", "2027-03-31",
                "--exceptions", exceptionsFile(dir, one), scan));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertTrue(messages.contains("warning: an exception does not accept the finding it names: cve CVE-2030-0001,"
                + " package org.example:lib (expires 2027-03-31)"), messages);
        assertFalse(messages.contains("matches no finding"), messages);
    }

    @Test
    void theNotesAboutExceptionsDoNotCountAFindingThatTheScannerSuppressed(@TempDir Path dir) throws Exception {
        String active = oneResult(dir, "CVE-2030-0001", "error", false);
        String suppressed = oneResult(dir, "CVE-2030-0002", "error", true);
        String both = "{\"exceptions\": ["
                + "{\"rule\": \"CVE-2030-0001\", \"path\": \"pom.xml\", \"reason\": \"r\", \"approvedBy\": \"a\","
                + " \"expires\": \"2027-03-31\"},"
                + "{\"rule\": \"CVE-2030-0002\", \"path\": \"pom.xml\", \"reason\": \"r\", \"approvedBy\": \"a\","
                + " \"expires\": \"2027-03-31\"}]}";
        String file = exceptionsFile(dir, both);

        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-03-31", "--exceptions", file, active, suppressed));
        String accepted = err.toString(StandardCharsets.UTF_8);
        assertTrue(accepted.contains("note: 1 finding is accepted by an exception"), accepted);

        err.reset();
        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-04-01", "--exceptions", file, active, suppressed));
        String expired = err.toString(StandardCharsets.UTF_8);
        assertTrue(expired.contains("warning: 1 finding has an exception that has expired"), expired);
    }

    @Test
    void theWarningAboutAnEntryThatMatchesNothingCleansTheTextOfTheEntry(@TempDir Path dir) throws Exception {
        String stale = "{\"exceptions\": [{\"cve\": \"CVE-2099-0001\", \"package\": \"lib\\u001b[31m\\nerror: forged\","
                + " \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"}]}";
        assertEquals(FixFirst.EXIT_OK, run("--run-date", "2027-03-31",
                "--exceptions", exceptionsFile(dir, stale), fixture("trivy.sarif")));
        String messages = err.toString(StandardCharsets.UTF_8);
        assertFalse(messages.contains("\u001b"), messages);
        assertFalse(messages.lines().anyMatch(l -> l.startsWith("error: forged")), messages);
        assertTrue(messages.contains("package lib[31m error: forged"), messages);
    }

    @Test
    void anExceptionsFileThatCannotBeUsedStopsTheRunWithTheInputErrorCode(@TempDir Path dir) throws Exception {
        String misspelled = """
                {"exceptions": [{"cve": "CVE-2021-44228", "package": "*", "reason": "r", "approvedBy": "a",
                  "expire": "2027-03-31"}]}
                """;
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("--run-date", "2027-03-31",
                "--exceptions", exceptionsFile(dir, misspelled), fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("has an unknown key \"expire\""),
                err.toString(StandardCharsets.UTF_8));
        assertEquals("", out.toString(StandardCharsets.UTF_8), "no report is written without the exceptions");
        err.reset();
        assertEquals(FixFirst.EXIT_INPUT_ERROR, run("--run-date", "2027-03-31",
                "--exceptions", dir.resolve("missing.json").toString(), fixture("trivy.sarif")));
    }

    @Test
    void theJsonReportRecordsTheExceptionsFileAndVerifyChecksItAgainstTheFile(@TempDir Path dir) throws Exception {
        String exceptions = exceptionsFile(dir, CRITICAL_PAIR);
        Path report = dir.resolve("report.json");
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--run-date", "2027-03-31",
                "--exceptions", exceptions, "--output", report.toString(), fixture("trivy.sarif")));

        JsonNode root = new ObjectMapper().readTree(report.toFile());
        assertEquals(2, root.get("summary").get("exceptions").get("accepted").asInt());
        assertEquals(0, root.get("summary").get("exceptions").get("stale").asInt());
        assertEquals("accepted", root.get("findings").get(0).get("exception").get("state").asText());
        assertEquals(2, root.get("exceptions").size());

        out.reset();
        assertEquals(FixFirst.EXIT_OK, run("verify", report.toString(), fixture("trivy.sarif"),
                "--exceptions", exceptions));
        assertTrue(out.toString(StandardCharsets.UTF_8).contains("Exceptions file"),
                out.toString(StandardCharsets.UTF_8));
        Files.writeString(Path.of(exceptions), CRITICAL_PAIR.replace("Not used.", "Not used at all."));
        assertEquals(Verify.EXIT_MISMATCH, run("verify", report.toString(), fixture("trivy.sarif"),
                "--exceptions", exceptions), "an exceptions file that was edited after the report is different");
    }

    @Test
    void anExceptionByFingerprintStillAppliesWhenASecondScannerReportsTheSameIssue(@TempDir Path dir) throws Exception {
        String result = "{\"version\": \"2.1.0\", \"runs\": [{\"tool\": {\"driver\": {\"name\": \"%s\"}}, \"results\": ["
                + "{\"ruleId\": \"%s\", \"level\": \"error\", \"message\": {\"text\": \"m\"},"
                + " \"properties\": {\"tags\": [\"external/cwe/cwe-89\"]}, \"locations\": [{\"physicalLocation\":"
                + " {\"artifactLocation\": {\"uri\": \"src/A.java\"}, \"region\": {\"startLine\": 5}}}]}]}]}";
        Path semgrep = Files.writeString(dir.resolve("semgrep.sarif"), result.formatted("Semgrep", "semgrep.sqli"));
        Path codeql = Files.writeString(dir.resolve("codeql.sarif"), result.formatted("CodeQL", "java/sql-injection"));
        Path report = dir.resolve("report.json");
        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--output", report.toString(), semgrep.toString()));
        String fingerprint = new ObjectMapper().readTree(report.toFile()).get("findings").get(0)
                .get("fingerprints").get("fixFirst/v2").asText();
        String exceptions = exceptionsFile(dir, "{\"exceptions\": [{\"fingerprint\": \"" + fingerprint
                + "\", \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2027-12-31\"}]}");

        assertEquals(FixFirst.EXIT_OK, run("--format", "json", "--output", report.toString(), "--run-date", "2027-01-15",
                "--fail-on", "high", "--exceptions", exceptions, semgrep.toString(), codeql.toString()));
        JsonNode root = new ObjectMapper().readTree(report.toFile());
        assertEquals("CodeQL", root.get("findings").get(0).get("tool").asText(), "the other tool's report is shown");
        assertEquals(1, root.get("summary").get("exceptions").get("accepted").asInt());
        assertEquals(0, root.get("summary").get("exceptions").get("stale").asInt());
    }

    @Test
    void exceptionsGivenTwiceAreAUsageError(@TempDir Path dir) throws Exception {
        String file = exceptionsFile(dir, CRITICAL_PAIR);
        assertEquals(FixFirst.EXIT_USAGE, run("--run-date", "2027-03-31", "--exceptions", file,
                "--exceptions", file, fixture("trivy.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("--exceptions given more than once"));
    }

    @Test
    void aScannerThatReportsNothingAnymoreIsWarnedAboutAndTheRunStillPasses(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, fixture("trivy.sarif"), fixture("gitleaks.sarif"));
        out.reset();
        err.reset();

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-new", "info", fixture("trivy.sarif")));
        String warnings = err.toString(StandardCharsets.UTF_8);
        assertTrue(warnings.contains("warning: the baseline has ") && warnings.contains(" and this run has none;"),
                warnings);
    }

    @Test
    void failOnNewAndFailOnRaisedPassWhenNothingChanged(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, fixture("trivy.sarif"), fixture("gitleaks.sarif"));

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-new", "info",
                "--fail-on-raised", "info", fixture("trivy.sarif"), fixture("gitleaks.sarif")));
        assertEquals("", err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void aFindingThatIsGoneIsCountedAsFixedAndNeverFailsTheBuild(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, fixture("trivy.sarif"), fixture("gitleaks.sarif"));

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-new", "info",
                "--fail-on-raised", "info", fixture("trivy.sarif")));
        assertTrue(out.toString(StandardCharsets.UTF_8).matches("(?s).*, [1-9][0-9]* fixed\\R.*"),
                out.toString(StandardCharsets.UTF_8));
    }

    @Test
    void aFindingThatEntersKevIsRaisedAndFailOnRaisedFailsTheBuild(@TempDir Path dir) throws Exception {
        String baseline = baselineOf(dir, fixture("trivy.sarif"));

        assertEquals(FixFirst.EXIT_OK, run("--baseline", baseline, "--fail-on-new", "info", fixture("trivy.sarif")),
                "nothing is new, and the exit code is 0 without --fail-on-raised");
        out.reset();
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--baseline", baseline, "--kev", intel("kev.json"),
                "--fail-on-raised", "info", fixture("trivy.sarif")));
        assertTrue(out.toString(StandardCharsets.UTF_8).matches("(?s).*, [1-9][0-9]* raised,.*"),
                out.toString(StandardCharsets.UTF_8));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("disclosed or raised finding"),
                err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void failOnNewAndFailOnRaisedNeedABaselineAndALevel() throws Exception {
        for (String option : new String[] {"--fail-on-new", "--fail-on-raised"}) {
            out.reset();
            err.reset();
            assertEquals(FixFirst.EXIT_USAGE, run(option, "high", fixture("trivy.sarif")), option);
            assertTrue(err.toString(StandardCharsets.UTF_8).contains(option + " needs --baseline"),
                    err.toString(StandardCharsets.UTF_8));
            assertTrue(out.toString(StandardCharsets.UTF_8).isEmpty(), "nothing is ranked after a usage error");
            err.reset();
            assertEquals(FixFirst.EXIT_USAGE, run(option, "urgent", "--baseline", "b.json", fixture("trivy.sarif")));
            assertTrue(err.toString(StandardCharsets.UTF_8).contains(option + " must be critical, high"),
                    err.toString(StandardCharsets.UTF_8));
        }
    }

    @Test
    void aMissingBaselineIsAnInputErrorWithoutAReport(@TempDir Path dir) throws Exception {
        assertEquals(FixFirst.EXIT_INPUT_ERROR,
                run("--baseline", dir.resolve("absent.json").toString(), fixture("semgrep.sarif")));
        assertTrue(out.toString(StandardCharsets.UTF_8).isEmpty(), "no report without the comparison");
    }

    @Test
    void failOnExitsWithFiveWhenAFindingIsAtTheLevelOrAbove() throws Exception {
        // semgrep.sarif: one high and one medium finding.
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "medium", fixture("semgrep.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("failing: 2 findings at medium or above (--fail-on medium)"), err.toString(StandardCharsets.UTF_8));
        assertTrue(out.toString(StandardCharsets.UTF_8).startsWith("2 findings:"), "the report is still written");
        assertFalse(out.toString(StandardCharsets.UTF_8).contains("failing"), "the reason is not in the report");
    }

    @Test
    void failOnPassesWhenEveryFindingIsBelowTheLevel() throws Exception {
        assertEquals(FixFirst.EXIT_OK, run("--fail-on", "critical", fixture("semgrep.sarif")));
        assertFalse(err.toString(StandardCharsets.UTF_8).contains("failing"));
    }

    @Test
    void failOnAcceptsAnyCaseAndTheEqualsForm() throws Exception {
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on=HIGH", fixture("semgrep.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("failing: 1 finding at high or above"));
    }

    @Test
    void failOnCountsThePriorityAfterKevNotTheScannersSeverity(@TempDir Path dir) throws Exception {
        String log4shell = oneResult(dir, "CVE-2021-44228", "warning", false);

        assertEquals(FixFirst.EXIT_OK, run("--fail-on", "critical", log4shell), "medium without KEV data");
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--kev", intel("kev.json"), "--fail-on", "critical", log4shell));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .contains("failing: 1 finding at critical (--fail-on critical)"), err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void failOnIgnoresSuppressedFindings(@TempDir Path dir) throws Exception {
        String suppressed = oneResult(dir, "CVE-2021-44228", "error", true);

        assertEquals(FixFirst.EXIT_OK, run("--fail-on", "info", suppressed));
        assertEquals(FixFirst.EXIT_OK, run("--fail-on", "info", "--include-suppressed", suppressed),
                "listing suppressed findings does not make them count");
    }

    @Test
    void failOnWritesTheReportFileBeforeFailing(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        assertEquals(FixFirst.EXIT_FAIL_ON, run("--fail-on", "high", "--format", "sarif",
                "--output", report.toString(), fixture("semgrep.sarif")));
        JsonNode sarif = new ObjectMapper().readTree(report.toFile());
        assertEquals(2, sarif.get("runs").get(0).get("results").size());
    }

    @Test
    void failOnWithAnUnknownLevelIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--fail-on", "severe", fixture("semgrep.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .startsWith("error: --fail-on must be critical, high, medium, low or info, was: severe"));
        assertTrue(out.toString(StandardCharsets.UTF_8).isEmpty(), "no report on a usage error");
    }

    @Test
    void failOnGivenTwiceIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--fail-on", "high", "--fail-on", "low", fixture("semgrep.sarif")));
    }

    private static List<String> names(Path dir) throws Exception {
        try (var files = Files.list(dir)) {
            return files.map(f -> f.getFileName().toString()).sorted().toList();
        }
    }

    @Test
    void aWriteThatFailsHalfwayLeavesThePreviousReportAndNoTemporaryFile(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Files.writeString(report, "previous");

        IOException failure = assertThrows(IOException.class,
                () -> FixFirst.writeTemporary(report, out -> {
                    out.write("partial".getBytes(StandardCharsets.UTF_8));
                    out.flush();
                    throw new IOException("No space left on device");
                }));

        assertEquals("No space left on device", failure.getMessage());
        assertEquals("previous", Files.readString(report));
        assertEquals(List.of("fix-first.sarif"), names(dir), "the temporary file is deleted");
    }

    @Test
    void theTemporaryFileIsHiddenNextToTheReportAndNotReadAsAScan(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Path temp = FixFirst.writeTemporary(report, out -> out.write('x'));

        assertEquals(dir, temp.getParent());
        String name = temp.getFileName().toString();
        assertTrue(name.startsWith(".fix-first.sarif.") && name.endsWith(".tmp"), name);
        assertFalse(name.endsWith(".sarif"), "a leftover file must not match *.sarif");
        assertFalse(Files.exists(report), "the report itself is not touched yet");
    }

    @Test
    void replaceSwapsInTheCompleteReport(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Files.writeString(report, "previous");
        Path temp = FixFirst.writeTemporary(report, out -> out.write("new".getBytes(StandardCharsets.UTF_8)));

        FixFirst.replace(temp, report, new PrintStream(err, true, StandardCharsets.UTF_8));

        assertEquals("new", Files.readString(report));
        assertEquals(List.of("fix-first.sarif"), names(dir));
    }

    @Test
    void keepPreviousLeavesNoTemporaryFileBehind(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Files.writeString(report, "previous");

        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--output", report.toString(), "--keep-previous",
                fixture("semgrep.sarif")));

        List<String> files = names(dir);
        assertEquals(2, files.size(), files.toString());
        assertTrue(files.contains("fix-first.sarif"));
        assertTrue(files.stream().anyMatch(f -> f.startsWith("fix-first.sarif.2")), "the kept copy: " + files);
    }

    @Test
    void anOutputThatIsADirectoryIsAnOutputErrorAndTheDirectoryStays(@TempDir Path dir) throws Exception {
        Path empty = Files.createDirectory(dir.resolve("reports"));

        assertEquals(FixFirst.EXIT_OUTPUT_ERROR, run("--output", empty.toString(), fixture("semgrep.sarif")));

        assertTrue(err.toString(StandardCharsets.UTF_8).contains("is a directory"), err.toString(StandardCharsets.UTF_8));
        assertTrue(Files.isDirectory(empty));
        assertEquals(List.of("reports"), names(dir), "no temporary file next to it either");
    }

    @Test
    void aMissingOutputDirectoryIsAnOutputError(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("no-such-dir").resolve("fix-first.sarif");

        assertEquals(FixFirst.EXIT_OUTPUT_ERROR, run("--output", report.toString(), fixture("semgrep.sarif")));

        assertTrue(err.toString(StandardCharsets.UTF_8).contains("no such directory"), err.toString(StandardCharsets.UTF_8));
        assertTrue(names(dir).isEmpty());
    }

    @Test
    void restorePreviousMovesTheKeptReportBackAndSaysSo(@TempDir Path dir) throws Exception {
        Path report = dir.resolve("fix-first.sarif");
        Path kept = Files.writeString(dir.resolve("fix-first.sarif.2026-12-12T11-00-00"), "previous");

        FixFirst.restorePrevious(kept, report, new PrintStream(err, true, StandardCharsets.UTF_8));

        assertEquals("previous", Files.readString(report));
        assertFalse(Files.exists(kept));
        assertTrue(err.toString(StandardCharsets.UTF_8).contains("the previous report is back at " + report),
                err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void restorePreviousNeverOverwritesAndSaysWhereThePreviousReportIs(@TempDir Path dir) throws Exception {
        Path report = Files.writeString(dir.resolve("fix-first.sarif"), "something else");
        Path kept = Files.writeString(dir.resolve("fix-first.sarif.2026-12-12T11-00-00"), "previous");

        FixFirst.restorePrevious(kept, report, new PrintStream(err, true, StandardCharsets.UTF_8));

        assertEquals("something else", Files.readString(report), "not overwritten");
        assertEquals("previous", Files.readString(kept));
        String note = err.toString(StandardCharsets.UTF_8);
        assertTrue(note.contains("the previous report could not be moved back (file already exists); it is at " + kept),
                note);
    }
}
