package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.ronkatz72.fixfirst.model.RunCoverage;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static io.github.ronkatz72.fixfirst.report.JsonReportTest.code;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.json;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the reports say about the scanner runs. The runs here are invented. */
class CoverageReportTest {

    /** A scanner that, like Trivy, writes nothing about its run but the results. */
    private static final RunCoverage SAYS_NOTHING = new RunCoverage("Scanner A", 0, null, null, null, null, null);

    /** A scanner that says all of it. */
    private static final RunCoverage SAYS_ALL = new RunCoverage("Scanner B", 12, true, 0, 2, 1, 40);

    private static ReportContext context(RunCoverage... runs) {
        return new ReportContext(false, null, null, null, 0, null, List.of(runs));
    }

    private static final List<RankedFinding> ONE = List.of(code("sqli", Severity.HIGH, false));

    private static String text(ReportContext context) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        new TextReport().write(ONE, context, buffer);
        return buffer.toString(StandardCharsets.UTF_8);
    }

    private static String textWithoutFindings(ReportContext context) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        new TextReport().write(List.of(), context, buffer);
        return buffer.toString(StandardCharsets.UTF_8);
    }

    private static boolean hasLine(String out, String line) {
        return out.lines().anyMatch(line::equals);
    }

    @Test
    void theJsonReportListsEveryRunWithNullForWhatTheRunDoesNotReport() throws Exception {
        JsonNode coverage = json(new JsonReport(), ONE, context(SAYS_NOTHING, SAYS_ALL)).get("coverage");

        assertEquals(2, coverage.size());
        JsonNode first = coverage.get(0);
        assertEquals("Scanner A", first.get("tool").asText());
        assertEquals(0, first.get("results").asInt());
        assertTrue(first.get("executionSuccessful").isNull());
        assertTrue(first.get("notifications").isNull());
        assertTrue(first.get("artifacts").isNull());
    }

    @Test
    void theJsonReportShowsWhatARunSaysAboutItself() throws Exception {
        JsonNode second = json(new JsonReport(), ONE, context(SAYS_NOTHING, SAYS_ALL)).get("coverage").get(1);

        assertEquals(12, second.get("results").asInt());
        assertTrue(second.get("executionSuccessful").asBoolean());
        assertEquals(0, second.get("notifications").get("errors").asInt());
        assertEquals(2, second.get("notifications").get("warnings").asInt());
        assertEquals(1, second.get("notifications").get("notes").asInt());
        assertEquals(40, second.get("artifacts").asInt());
    }

    @Test
    void aRunThatDidNotReportResultsIsNullAndNotZeroInTheJsonReport() throws Exception {
        JsonNode run = json(new JsonReport(), List.of(),
                context(new RunCoverage("Scanner C", null, null, null, null, null, null))).get("coverage").get(0);

        assertTrue(run.get("results").isNull());
    }

    @Test
    void withoutScannerRunsTheJsonCoverageIsAnEmptyListAndTheTextHasNoLine() throws Exception {
        assertEquals(0, json(new JsonReport(), ONE, context()).get("coverage").size());
        assertFalse(text(context()).contains("Scanner run:"));
    }

    @Test
    void theTextReportHasOneLineForEachRunAndSaysWhatWasNotReported() {
        String out = text(context(SAYS_NOTHING, SAYS_ALL));

        assertTrue(hasLine(out, "Scanner run: Scanner A, status unknown, 0 results, files scanned not reported"), out);
        assertTrue(hasLine(out, "Scanner run: Scanner B, status completed, 12 results, 2 warnings, 1 note, 40 files listed"), out);
    }

    @Test
    void theTextReportSaysWhenARunDidNotSucceedAndCountsErrors() {
        String out = text(context(new RunCoverage("Scanner D", 1, false, 1, 0, 0, null)));

        assertTrue(hasLine(out, "Scanner run: Scanner D, status failed, 1 result, 1 error, files scanned not reported"), out);
    }

    @Test
    void aScannerNameCannotInjectControlCharactersIntoTheTextReport() {
        String out = text(context(new RunCoverage("Scanner\u001b[31m E", 0, null, null, null, null, null)));

        assertFalse(out.contains("\u001b"), out);
    }

    @Test
    void theSarifReportCarriesTheSameCoverageInTheRunProperties() throws Exception {
        ReportContext context = context(SAYS_NOTHING, SAYS_ALL);

        JsonNode inSarif = json(new SarifReport(), ONE, context).get("runs").get(0).get("properties").get("coverage");

        assertEquals(json(new JsonReport(), ONE, context).get("coverage"), inSarif);
    }

    @Test
    void theSarifReportHasAnEmptyCoverageListWhenNoScannerRunWasRead() throws Exception {
        JsonNode coverage = json(new SarifReport(), ONE, context()).get("runs").get(0).get("properties").get("coverage");

        assertEquals(0, coverage.size());
    }

    @Test
    void theMarkdownReportHasOneBulletForEachRunWithTheNameInACodeSpan() {
        String md = MarkdownReport.render(ONE, context(SAYS_NOTHING, SAYS_ALL), "");

        assertTrue(md.lines().anyMatch(
                "- Scanner run: `Scanner A`, status unknown, 0 results, files scanned not reported"::equals), md);
        assertTrue(md.lines().anyMatch(
                "- Scanner run: `Scanner B`, status completed, 12 results, 2 warnings, 1 note, 40 files listed"::equals), md);
        assertFalse(MarkdownReport.render(ONE, context(), "").contains("Scanner run"));
    }

    @Test
    void theStatusIsFailedCompletedOrUnknownFromWhatTheRunSays() {
        assertEquals(RunCoverage.Status.FAILED, new RunCoverage("x", 0, false, null, null, null, null).status());
        assertEquals(RunCoverage.Status.FAILED, new RunCoverage("x", 0, true, 1, 0, 0, null).status(),
                "an error notification fails a run that says it succeeded");
        assertEquals(RunCoverage.Status.FAILED, new RunCoverage("x", 0, null, 2, 0, 0, null).status(),
                "an error notification fails a run that says nothing about success");
        assertEquals(RunCoverage.Status.COMPLETED, new RunCoverage("x", 0, true, 0, 3, 3, null).status(),
                "warnings and notes do not fail a run");
        assertEquals(RunCoverage.Status.COMPLETED, new RunCoverage("x", 0, true, null, null, null, null).status());
        assertEquals(RunCoverage.Status.UNKNOWN, new RunCoverage("x", 0, null, null, null, null, null).status());
        assertEquals(RunCoverage.Status.UNKNOWN, new RunCoverage("x", 0, null, 0, 1, 0, null).status(),
                "notifications without a success statement are not a success");
    }

    @Test
    void theJsonReportHasTheStatusOfEachRunInLowerCase() throws Exception {
        JsonNode coverage = json(new JsonReport(), ONE, context(SAYS_NOTHING, SAYS_ALL,
                new RunCoverage("Scanner D", 1, false, 1, 0, 0, null))).get("coverage");

        assertEquals("unknown", coverage.get(0).get("status").asText());
        assertEquals("completed", coverage.get(1).get("status").asText());
        assertEquals("failed", coverage.get(2).get("status").asText());
    }

    @Test
    void aReportWithNoFindingsAndARunOfUnknownStatusSaysThatThisIsNotProofOfACleanProject() {
        String out = textWithoutFindings(context(SAYS_NOTHING, SAYS_ALL));

        assertTrue(hasLine(out, "Note: No findings, but Scanner A did not say that it completed, so for it nothing"
                + " here shows that anything was scanned. No findings is not proof of a clean project."), out);
    }

    @Test
    void theNoteNamesEveryRunThatDidNotCompleteOnceAndSaysThemInThePlural() {
        String out = textWithoutFindings(context(SAYS_NOTHING, SAYS_NOTHING,
                new RunCoverage("Scanner D", 1, false, 1, 0, 0, null)));

        assertTrue(out.contains("Note: No findings, but Scanner A, Scanner D did not say that they completed, so for"
                + " them nothing here shows"), out);
    }

    @Test
    void whenEveryRunCompletedTheNoteSaysThatCompletedDoesNotMeanTheWholeProjectWasScanned() {
        String out = textWithoutFindings(context(SAYS_ALL));

        assertTrue(hasLine(out, "Note: No findings. A scanner's status completed is its own statement and does not"
                + " say that the whole project was scanned."), out);
    }

    @Test
    void thereIsNoNoteWhenThereAreFindingsOrNoScannerRunWasRead() {
        assertFalse(text(context(SAYS_NOTHING)).contains("Note: No findings"));
        assertFalse(textWithoutFindings(context()).contains("Note:"));
    }

    @Test
    void theMarkdownReportHasTheNoteForNoFindingsWithTheNameInACodeSpan() {
        String md = MarkdownReport.render(List.of(), context(SAYS_NOTHING), "");

        assertTrue(md.lines().anyMatch(("- No findings, but `Scanner A` did not say that it completed, so for it"
                + " nothing here shows that anything was scanned. No findings is not proof of a clean project.")::equals), md);
        assertFalse(MarkdownReport.render(ONE, context(SAYS_NOTHING), "").contains("No findings"));
    }

    @Test
    void aRunCannotHaveNegativeCountsOrOnlyOneOfErrorsAndWarnings() {
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", -1, null, null, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", 0, null, 1, null, null, null));
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", 0, null, null, null, null, -1));
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", 0, null, 0, 0, -1, null));
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", 0, null, 1, 1, null, null),
                "errors and warnings without notes");
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", 0, null, null, null, 1, null),
                "notes without errors and warnings");
        assertThrows(IllegalArgumentException.class, () -> new RunCoverage("x", 0, null, null, 0, 0, null),
                "warnings and notes without errors");
    }
}
