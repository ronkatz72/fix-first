package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static io.github.ronkatz72.fixfirst.report.JsonReportTest.code;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.json;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.ronkatz72.fixfirst.model.Severity;

class RunInfoTest {

    private static final String SHA1 = "3bc246f2fc5c0123456789abcdef0123456789ab";
    private static final String SHA256 = "0123456789abcdef".repeat(4);

    private static ReportContext context(RunInfo run) {
        return new ReportContext(false, null, null, null, 0, run);
    }

    private static String text(RunInfo run) {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        new TextReport().write(List.of(code("sqli", Severity.HIGH, false)), context(run), buffer);
        return buffer.toString(StandardCharsets.UTF_8);
    }

    private static boolean hasLine(String out, String line) {
        return out.lines().anyMatch(line::equals);
    }

    @Test
    void aJsonReportWithoutRunOptionsHasNoRunPart() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(code("sqli", Severity.HIGH, false)), context(null));
        assertFalse(root.has("run"));
    }

    @Test
    void aJsonReportWithAllThreeValuesRecordsThemAsGiven() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(code("sqli", Severity.HIGH, false)),
                context(new RunInfo("2026-12-26T03:00:00Z", "51984313310-1", SHA1)));
        JsonNode run = root.get("run");
        assertEquals("2026-12-26T03:00:00Z", run.get("date").asText());
        assertEquals("51984313310-1", run.get("id").asText());
        assertEquals(SHA1, run.get("commit").asText());
    }

    @Test
    void aValueThatWasNotGivenIsNullInTheJsonReport() throws Exception {
        for (RunInfo run : List.of(new RunInfo("2026-12-26", null, null), new RunInfo(null, "run-7", null),
                new RunInfo(null, null, SHA256))) {
            JsonNode node = json(new JsonReport(), List.of(), context(run)).get("run");
            assertEquals(3, node.size(), "the three keys are always there: " + node);
            assertEquals(run.date() == null, node.get("date").isNull());
            assertEquals(run.id() == null, node.get("id").isNull());
            assertEquals(run.commit() == null, node.get("commit").isNull());
        }
    }

    @Test
    void aDateAloneKeepsTheDateAsGivenInJsonButBecomesTheStartOfThatDayInSarif() throws Exception {
        ReportContext context = context(new RunInfo("2026-12-26", null, null));
        assertEquals("2026-12-26", json(new JsonReport(), List.of(), context).get("run").get("date").asText());
        assertEquals("2026-12-26T00:00:00Z", new RunInfo("2026-12-26", null, null).instant());
        assertEquals("2026-12-26T03:00:00Z", new RunInfo("2026-12-26T03:00:00Z", null, null).instant());
        assertNull(new RunInfo(null, "x", null).instant());
    }

    @Test
    void sarifKeepsTheRunInTheRunPropertiesAndNeverWritesAutomationDetails() throws Exception {
        JsonNode run = json(new SarifReport(), List.of(code("sqli", Severity.HIGH, false)),
                context(new RunInfo("2026-12-26", "run-7", SHA1))).get("runs").get(0);
        assertEquals("run-7", run.get("properties").get("run").get("id").asText());
        assertEquals(SHA1, run.get("properties").get("run").get("commit").asText());
        assertFalse(run.has("automationDetails"),
                "code scanning takes its category from automationDetails, so fix-first leaves it alone");
    }

    @Test
    void sarifWithNoFindingsStaysValidWithAndWithoutRunValues() throws Exception {
        JsonNode with = json(new SarifReport(), List.of(), context(new RunInfo(null, "run-7", null))).get("runs").get(0);
        JsonNode without = json(new SarifReport(), List.of(), context(null)).get("runs").get(0);
        assertEquals(0, with.get("results").size());
        assertEquals(0, without.get("results").size());
        assertTrue(with.get("properties").has("run"));
        assertFalse(without.get("properties").has("run"));
    }

    @Test
    void theTextReportHasOneRunLineOnlyWhenAValueWasGiven() {
        assertFalse(text(null).contains("Scan run:"));
        assertTrue(hasLine(text(new RunInfo("2026-12-26", "run-7", SHA1)),
                "Scan run: date 2026-12-26, id run-7, commit 3bc246f2fc5c"), text(new RunInfo("2026-12-26", "run-7", SHA1)));
        assertTrue(hasLine(text(new RunInfo(null, "run-7", null)), "Scan run: id run-7"));
    }

    @Test
    void theMarkdownReportShowsTheRunInACodeSpanOnlyWhenAValueWasGiven() {
        List<io.github.ronkatz72.fixfirst.prioritize.RankedFinding> ranked = List.of(code("sqli", Severity.HIGH, false));
        assertFalse(MarkdownReport.render(ranked, context(null), "").contains("Scan run"));
        String md = MarkdownReport.render(ranked, context(new RunInfo(null, null, SHA1)), "");
        assertTrue(md.lines().anyMatch("- Scan run: `commit 3bc246f2fc5c`"::equals), md);
    }

    @Test
    void theSameInputAndOptionsGiveTheSameReportEveryTime() throws Exception {
        ReportContext context = context(new RunInfo("2026-12-26", "run-7", SHA1));
        ByteArrayOutputStream a = new ByteArrayOutputStream();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        new JsonReport().write(List.of(code("sqli", Severity.HIGH, false)), context, a);
        new JsonReport().write(List.of(code("sqli", Severity.HIGH, false)), context, b);
        assertEquals(a.toString(StandardCharsets.UTF_8), b.toString(StandardCharsets.UTF_8));
    }

    @Test
    void validDatesAreAcceptedAndImpossibleOnesAreNot() {
        for (String ok : new String[] {"2026-12-26", "2026-12-26T03:00:00Z", "2026-12-26T03:00:00.123Z", "2024-02-29"}) {
            assertEquals(ok, new RunInfo(ok, null, null).date());
        }
        for (String bad : new String[] {"", "2026-13-01", "2026-02-30", "2025-02-29", "26-12-26", "2026-12-26 03:00",
                "2026-12-26T03:00:00", "2026-12-26T03:00:00+01:00", "yesterday", "2026-12-26\n"}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> new RunInfo(bad, null, null), "[" + bad + "]");
            assertTrue(e.getMessage().startsWith("--run-date must be"), e.getMessage());
        }
    }

    @Test
    void aRunIdTakesLettersDigitsAndFewPunctuationMarksUpToSixtyFourCharacters() {
        for (String ok : new String[] {"1", "51984313310-1", "a.b_c-d:e/f", "A".repeat(64)}) {
            assertEquals(ok, new RunInfo(null, ok, null).id());
        }
        for (String bad : new String[] {"", "has space", "quote\"", "back`tick", "new\nline", "tab\t", "semi;colon",
                "dollar$", "A".repeat(65), "caf\u00e9"}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> new RunInfo(null, bad, null), "[" + bad + "]");
            assertTrue(e.getMessage().startsWith("--run-id must be"), e.getMessage());
        }
    }

    @Test
    void aCommitIsLowerCaseHexadecimalOfExactlyFortyOrSixtyFourCharacters() {
        assertEquals(SHA1, new RunInfo(null, null, SHA1).commit());
        assertEquals(SHA256, new RunInfo(null, null, SHA256).commit());
        for (String bad : new String[] {"", "main", "refs/heads/main", SHA1.toUpperCase(), SHA1.substring(1),
                SHA1 + "0", "g".repeat(40), SHA1.substring(0, 12)}) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                    () -> new RunInfo(null, null, bad), "[" + bad + "]");
            assertTrue(e.getMessage().startsWith("--commit-sha must be"), e.getMessage());
        }
    }

    @Test
    void noValueMeansNoRunInformationAtAll() {
        assertNull(RunInfo.ofOrNull(null, null, null));
    }

    @Test
    void theDayIsTheDateAsGivenOrTheUtcDatePartOfTheInstant() {
        assertEquals(java.time.LocalDate.of(2026, 12, 26), new RunInfo("2026-12-26", null, null).day());
        assertEquals(java.time.LocalDate.of(2026, 12, 26), new RunInfo("2026-12-26T23:59:59Z", null, null).day());
        assertEquals(null, new RunInfo(null, "run-1", null).day());
    }
}
