package io.github.ronkatz72.fixfirst;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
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
    void anUnknownFormatIsAUsageError() throws Exception {
        assertEquals(FixFirst.EXIT_USAGE, run("--format", "xml", fixture("semgrep.sarif")));
        assertTrue(err.toString(StandardCharsets.UTF_8)
                .startsWith("error: --format must be text, json or sarif, was: xml"));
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
}
