package io.github.ronkatz72.fixfirst;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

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
}
