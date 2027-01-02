package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionsFile;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;

import static io.github.ronkatz72.fixfirst.report.JsonReportTest.code;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.json;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.raisedByKev;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What the reports say about exceptions (#96): an accepted finding, one whose exception expired,
 * and an entry that matches nothing. All data here is invented.
 */
class ExceptionsReportTest {

    private static final String FILE = """
            {"exceptions": [
              {"cve": "CVE-2021-44228", "package": "org.example:lib",
               "reason": "Not reachable.", "approvedBy": "A. Name", "expires": "2027-03-31", "ticket": "SEC-1"},
              {"rule": "sqli", "path": "src/Login.java",
               "reason": "Input is checked upstream.", "approvedBy": "B. Name", "expires": "2027-01-31"},
              {"cve": "CVE-2099-0001", "package": "*",
               "reason": "Was fixed.", "approvedBy": "A. Name", "expires": "2027-12-31"}
            ]}
            """;

    @TempDir
    Path dir;

    private ExceptionsFile file(String json) throws Exception {
        Path path = dir.resolve("exceptions.json");
        Files.writeString(path, json, StandardCharsets.UTF_8);
        return ExceptionsFile.load(path);
    }

    /**
     * The same objects for the whole test: an exception is tied to a finding by identity, as
     * two findings that are equal can still be told apart.
     */
    private final List<RankedFinding> ranked = List.of(raisedByKev(), code("sqli", Severity.HIGH, false));

    private List<RankedFinding> findings() {
        return ranked;
    }

    private ReportContext context(String json, LocalDate today) throws Exception {
        ExceptionsFile file = file(json);
        Exceptions exceptions = Exceptions.apply(file, ranked,
                Fingerprint.v2(ranked.stream().map(RankedFinding::finding).toList()), today);
        return new ReportContext(false, null, null, null, 0, null, List.of(),
                new Inputs(List.of(), null, null, file.sha256()), exceptions);
    }

    private static String render(ReportFormat format, List<RankedFinding> ranked, ReportContext context)
            throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        format.write(ranked, context, new PrintStream(out, true, StandardCharsets.UTF_8));
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void theJsonReportMarksTheAcceptedFindingWithTheReasonTheApproverAndTheDay() throws Exception {
        JsonNode root = json(new JsonReport(), findings(), context(FILE, LocalDate.of(2027, 1, 15)));
        JsonNode accepted = root.get("findings").get(0).get("exception");
        assertEquals("accepted", accepted.get("state").asText());
        assertEquals("Not reachable.", accepted.get("reason").asText());
        assertEquals("A. Name", accepted.get("approvedBy").asText());
        assertEquals("2027-03-31", accepted.get("expires").asText());
        assertEquals("SEC-1", accepted.get("ticket").asText());
        assertEquals("accepted", root.get("findings").get(1).get("exception").get("state").asText());
    }

    @Test
    void theDayAfterAnExceptionExpiresTheFindingIsMarkedExpiredAndCountedAgain() throws Exception {
        JsonNode root = json(new JsonReport(), findings(), context(FILE, LocalDate.of(2027, 2, 1)));
        // The second entry expired on 2027-01-31, so on 2027-02-01 the code finding is not accepted.
        JsonNode code = root.get("findings").get(1);
        assertEquals("expired", code.get("exception").get("state").asText());
        JsonNode counts = root.get("summary").get("exceptions");
        assertEquals(1, counts.get("accepted").asInt());
        assertEquals(1, counts.get("expired").asInt());
        assertEquals(1, counts.get("stale").asInt());
    }

    @Test
    void theSummaryCountsFindingsAndNotThePerEntryMatchesAndAnEntryThatMatchesNothingIsStale() throws Exception {
        JsonNode root = json(new JsonReport(), findings(), context(FILE, LocalDate.of(2027, 1, 31)));
        assertEquals(2, root.get("summary").get("exceptions").get("accepted").asInt(),
                "on the day of expiry the exception still applies");
        JsonNode entries = root.get("exceptions");
        assertEquals(3, entries.size());
        assertEquals(1, entries.get(0).get("matches").asInt());
        assertFalse(entries.get(0).get("stale").asBoolean());
        assertEquals("org.example:lib", entries.get(0).get("package").asText());
        assertTrue(entries.get(0).get("path").isNull(), "a value the entry does not use is null");
        assertEquals(0, entries.get(2).get("matches").asInt());
        assertTrue(entries.get(2).get("stale").asBoolean());
        assertEquals("CVE-2099-0001", entries.get(2).get("cve").asText());
    }

    @Test
    void aFindingWithoutAnExceptionHasANullOneWhenAFileWasGiven() throws Exception {
        String onlyStale = "{\"exceptions\": [{\"cve\": \"CVE-2099-0001\", \"package\": \"*\", \"reason\": \"r\","
                + " \"approvedBy\": \"a\", \"expires\": \"2027-12-31\"}]}";
        JsonNode root = json(new JsonReport(), findings(), context(onlyStale, LocalDate.of(2027, 1, 1)));
        assertTrue(root.get("findings").get(0).has("exception"));
        assertTrue(root.get("findings").get(0).get("exception").isNull());
    }

    @Test
    void theHashOfTheFileIsRecordedWithTheOtherInputs() throws Exception {
        ReportContext context = context(FILE, LocalDate.of(2027, 2, 1));
        JsonNode root = json(new JsonReport(), findings(), context);
        assertEquals(context.inputs().exceptions(), root.get("inputs").get("exceptions").get("sha256").asText());
        assertEquals(64, context.inputs().exceptions().length());
    }

    @Test
    void aReportMadeWithoutAnExceptionsFileHasNoExceptionsPartAtAll() throws Exception {
        JsonNode root = json(new JsonReport(), findings(), ReportContext.withoutIntel(false));
        assertFalse(root.has("exceptions"));
        assertFalse(root.get("summary").has("exceptions"));
        assertFalse(root.get("inputs").has("exceptions"));
        assertFalse(root.get("findings").get(0).has("exception"));
    }

    @Test
    void sarifKeepsAnAcceptedResultOpenAndSaysInItsMessageWhoAcceptedItUntilWhenAndWhy() throws Exception {
        JsonNode root = json(new SarifReport(), findings(), context(FILE, LocalDate.of(2027, 2, 1)));
        JsonNode results = root.get("runs").get(0).get("results");
        JsonNode accepted = results.get(0);
        assertFalse(accepted.has("suppressions"), "code scanning does not read suppressions, and fix-first hides nothing");
        assertTrue(accepted.get("message").get("text").asText()
                .endsWith(" Accepted by A. Name until 2027-03-31: Not reachable."), accepted.toString());
        assertEquals("accepted", accepted.get("properties").get("exception").get("state").asText());
        JsonNode expired = results.get(1);
        assertFalse(expired.has("suppressions"));
        assertTrue(expired.get("message").get("text").asText().endsWith(" An exception for it expired on 2027-01-31."));
        assertEquals("expired", expired.get("properties").get("exception").get("state").asText());
        JsonNode properties = root.get("runs").get(0).get("properties");
        assertEquals(1, properties.get("summary").get("exceptions").get("accepted").asInt());
        assertEquals(3, properties.get("exceptions").size());
    }

    @Test
    void sarifCleansTheTextOfTheExceptionsFileInTheMessageOfTheResult() throws Exception {
        String hostile = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\","
                + " \"reason\": \"line one\\nline two \\u001b[31mred \\u202eflipped\","
                + " \"approvedBy\": \"A. Name\", \"expires\": \"2027-03-31\"}]}";
        String text = json(new SarifReport(), findings(), context(hostile, LocalDate.of(2027, 2, 1)))
                .get("runs").get(0).get("results").get(0).get("message").get("text").asText();
        assertTrue(text.endsWith("Accepted by A. Name until 2027-03-31: line one line two [31mred flipped"), text);
        assertFalse(text.contains("\u001b") || text.contains("\u202e"), text);
        assertEquals(1, text.lines().filter(l -> l.contains("Accepted by")).count(), "the reason stays on one line");
    }

    @Test
    void aFindingTheScannerSuppressedKeepsOnlyTheScannersSuppressionAndShowsTheExceptionInEveryReport()
            throws Exception {
        RankedFinding suppressed = raisedByKev();
        Finding f = suppressed.finding();
        RankedFinding both = new RankedFinding(new Finding(f.tool(), f.ruleId(), f.severity(), f.securitySeverity(),
                f.message(), f.location(), f.cwes(), f.cves(), true), suppressed.priority(), suppressed.kev(),
                suppressed.epssCve(), suppressed.epss(), suppressed.epssPercentile(), suppressed.reasons());
        List<RankedFinding> ranked = List.of(both);
        ExceptionsFile file = file(FILE);
        Exceptions exceptions = Exceptions.apply(file, ranked, Fingerprint.v2(List.of(both.finding())),
                LocalDate.of(2027, 1, 15));
        ReportContext context = new ReportContext(true, null, null, null, 0, null, List.of(), Inputs.none(), exceptions);

        JsonNode result = json(new SarifReport(), ranked, context).get("runs").get(0).get("results").get(0);
        assertEquals(1, result.get("suppressions").size());
        assertEquals("Suppressed by " + f.tool(), result.get("suppressions").get(0).get("justification").asText());
        JsonNode listed = json(new JsonReport(), ranked, context).get("suppressed").get(0).get("exception");
        assertEquals("accepted", listed.get("state").asText());
        String md = render(new MarkdownReport(), ranked, context);
        assertTrue(md.contains("- Exception: **accepted** until `2027-03-31` by `A. Name`"), md);
        String text = render(new TextReport(), ranked, context);
        assertTrue(text.contains("[accepted] "), text);
    }

    @Test
    void anExpiredExceptionOnAFindingTheScannerSuppressedDoesNotSayThatTheFindingCountsAgain() throws Exception {
        RankedFinding suppressed = raisedByKev();
        Finding f = suppressed.finding();
        RankedFinding both = new RankedFinding(new Finding(f.tool(), f.ruleId(), f.severity(), f.securitySeverity(),
                f.message(), f.location(), f.cwes(), f.cves(), true), suppressed.priority(), suppressed.kev(),
                suppressed.epssCve(), suppressed.epss(), suppressed.epssPercentile(), suppressed.reasons());
        List<RankedFinding> ranked = List.of(both);
        Exceptions exceptions = Exceptions.apply(file(FILE), ranked, Fingerprint.v2(List.of(both.finding())),
                LocalDate.of(2028, 1, 1));
        ReportContext context = new ReportContext(true, null, null, null, 0, null, List.of(), Inputs.none(), exceptions);
        assertFalse(render(new TextReport(), ranked, context).contains("counts again"));
        assertFalse(render(new MarkdownReport(), ranked, context).contains("counts again"));
    }

    @Test
    void theMarkdownReportShowsTheCountsTheAcceptedFindingAndEachStaleEntryAsCodeSpans() throws Exception {
        String md = render(new MarkdownReport(), findings(), context(FILE, LocalDate.of(2027, 2, 1)));
        assertTrue(md.contains("- Exceptions: **1 accepted**, 1 expired and counted again, 1 matching no finding\n"), md);
        assertTrue(md.contains("   - Exception: **accepted** until `2027-03-31` by `A. Name`: `Not reachable.`,"
                + " ticket `SEC-1`\n"), md);
        assertTrue(md.contains("   - Exception: **expired** on `2027-01-31` (approved by `B. Name`),"
                + " so this finding counts again\n"), md);
        assertTrue(md.contains("- Exception matching no finding: `cve CVE-2099-0001, package *`, expires `2027-12-31`."
                + " Remove it from the exceptions file if the finding is fixed, or check it for a typo.\n"), md);
        assertTrue(md.contains("1. **CRITICAL**, score "), "the line the action counts findings by is unchanged");
    }

    @Test
    void textFromTheExceptionsFileCannotAddALinkAMentionOrAnEscapeSequenceToAReport() throws Exception {
        String hostile = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\","
                + " \"reason\": \"[click](https://example.invalid) @everyone \\u001b[31mred\","
                + " \"approvedBy\": \"![x](https://example.invalid/p.png)\", \"expires\": \"2027-03-31\"}]}";
        ReportContext context = context(hostile, LocalDate.of(2027, 2, 1));
        String md = render(new MarkdownReport(), findings(), context);
        assertTrue(md.contains("`[click](https://example.invalid) @everyone [31mred`"), md);
        assertTrue(md.contains("`![x](https://example.invalid/p.png)`"), md);
        assertFalse(md.contains("\u001b"));
        String text = render(new TextReport(), findings(), context);
        assertFalse(text.contains("\u001b"), text);
    }

    @Test
    void theTextReportSaysWhatTheExceptionsDidInTheSummaryAndUnderEachFinding() throws Exception {
        String text = render(new TextReport(), findings(), context(FILE, LocalDate.of(2027, 2, 1)));
        assertTrue(text.contains("Exceptions: 1 accepted, 1 expired and counted again, 1 matching no finding"), text);
        assertTrue(text.contains("     accepted until 2027-03-31 by A. Name: Not reachable. (SEC-1)"), text);
        assertTrue(text.contains("     exception expired on 2027-01-31 (approved by B. Name),"
                + " so this finding counts again"), text);
        assertTrue(text.contains("Exception matching no finding: cve CVE-2099-0001, package * (expires 2027-12-31)."
                + " Remove it from the exceptions file if the finding is fixed, or check it for a typo."), text);
        assertTrue(text.contains("  1. CRITICAL"), "the first line of a finding starts as before: " + text);
        assertTrue(text.lines().anyMatch(l -> l.startsWith("  1. CRITICAL") && l.contains("[accepted] [")), text);
        assertTrue(text.lines().anyMatch(l -> l.contains("[exception expired] [")), text);
    }

    @Test
    void anEmptyExceptionsFileStillSaysTheFileWasUsed() throws Exception {
        ReportContext context = context("{\"exceptions\": []}", LocalDate.of(2027, 2, 1));
        JsonNode root = json(new JsonReport(), findings(), context);
        assertEquals(0, root.get("summary").get("exceptions").get("accepted").asInt());
        assertEquals(0, root.get("exceptions").size());
        assertTrue(render(new TextReport(), findings(), context)
                .contains("Exceptions: 0 accepted, 0 expired and counted again, 0 matching no finding"));
    }

    @Test
    void moreThanTenEntriesThatMatchNothingAreListedTenAtATimeAndTheRestIsCounted() throws Exception {
        StringBuilder json = new StringBuilder("{\"exceptions\": [");
        for (int i = 1; i <= 12; i++) {
            json.append(i == 1 ? "" : ",").append(String.format(
                    "{\"cve\": \"CVE-2099-%04d\", \"package\": \"*\", \"reason\": \"r\", \"approvedBy\": \"a\","
                            + " \"expires\": \"2027-12-31\"}", i));
        }
        ReportContext context = context(json.append("]}").toString(), LocalDate.of(2027, 2, 1));
        String text = render(new TextReport(), findings(), context);
        assertTrue(text.contains("CVE-2099-0010") && !text.contains("CVE-2099-0011"), text);
        assertTrue(text.contains("and 2 more exceptions matching no finding, all of them are in the JSON report"), text);
        assertEquals(12, json(new JsonReport(), findings(), context).get("exceptions").size());
    }

    @Test
    void aValueOfTheExceptionsFileIsCutShortInMarkdownSoThatItCannotPushFindingsOutOfTheReport() throws Exception {
        String longReason = "x".repeat(1000);
        String json = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\","
                + " \"reason\": \"" + longReason + "\", \"approvedBy\": \"A. Name\", \"expires\": \"2027-03-31\"}]}";
        String md = render(new MarkdownReport(), findings(), context(json, LocalDate.of(2027, 2, 1)));
        assertFalse(md.contains("x".repeat(201)), "the value is cut at 200 characters");
        assertTrue(md.contains("x".repeat(197) + "..."), md);
        assertTrue(json(new JsonReport(), findings(), context(json, LocalDate.of(2027, 2, 1)))
                .get("exceptions").get(0).get("reason").asText().length() == 1000, "the JSON report has all of it");
    }

    @Test
    void aBacktickOrALineBreakInTheReasonStaysInsideItsCodeSpanInMarkdown() throws Exception {
        String json = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\","
                + " \"reason\": \"a```b\\n2. **CRITICAL**, score 9.9: fake\", \"approvedBy\": \"A. Name\","
                + " \"expires\": \"2027-03-31\"}]}";
        String md = render(new MarkdownReport(), findings(), context(json, LocalDate.of(2027, 2, 1)));
        assertEquals(1, md.lines().filter(l -> l.matches("^[0-9]+\\. \\*\\*[A-Z]+\\*\\*, score .*")
                && l.contains("CVE-2021-44228")).count(), md);
        assertFalse(md.lines().anyMatch(l -> l.startsWith("2. **CRITICAL**")), md);
    }

    @Test
    void anEntryWrittenForAnotherToolsRuleIsNotStaleWhenThatToolsReportWasMergedIntoTheFinding() throws Exception {
        RankedFinding other = code("java/sql-injection", Severity.HIGH, false);
        RankedFinding shown = code("semgrep.sqli", Severity.HIGH, false);
        RankedFinding merged = new RankedFinding(shown.finding(), shown.priority(), shown.kev(), shown.epssCve(),
                shown.epss(), shown.epssPercentile(), shown.reasons(), List.of(other.finding()));
        List<RankedFinding> ranked = List.of(merged);
        String json = "{\"exceptions\": [{\"rule\": \"java/sql-injection\", \"path\": \"src/Login.java\","
                + " \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"}]}";
        Exceptions exceptions = Exceptions.apply(file(json), ranked, Fingerprint.v2(List.of(merged.finding())),
                LocalDate.of(2027, 2, 1));
        assertEquals(1, exceptions.acceptedCount(ranked), "the merged finding is accepted");
        assertTrue(exceptions.stale().isEmpty(), "and the entry is not reported as matching nothing");
    }

    @Test
    void anEntryThatMatchesTwoFindingsCountsBothAndTwoEntriesOnOneFindingCountItOnce() throws Exception {
        List<RankedFinding> two = List.of(raisedByKev(), raisedByKev());
        String json = "{\"exceptions\": ["
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"*\", \"reason\": \"r\", \"approvedBy\": \"a\","
                + " \"expires\": \"2027-03-31\"},"
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"b\", \"expires\": \"2027-06-30\"}]}";
        Exceptions exceptions = Exceptions.apply(file(json), two,
                Fingerprint.v2(two.stream().map(RankedFinding::finding).toList()), LocalDate.of(2027, 2, 1));
        assertEquals(List.of(2, 2), exceptions.covered());
        assertEquals(2, exceptions.acceptedCount(two), "two findings, not the four matches");
    }

    @Test
    void theMarkdownReportListsTenEntriesThatMatchNothingAndCountsTheRest() throws Exception {
        StringBuilder json = new StringBuilder("{\"exceptions\": [");
        for (int i = 1; i <= 12; i++) {
            json.append(i == 1 ? "" : ",").append(String.format(
                    "{\"cve\": \"CVE-2099-%04d\", \"package\": \"*\", \"reason\": \"r\", \"approvedBy\": \"a\","
                            + " \"expires\": \"2027-12-31\"}", i));
        }
        String md = render(new MarkdownReport(), findings(), context(json.append("]}").toString(), LocalDate.of(2027, 2, 1)));
        assertTrue(md.contains("CVE-2099-0010") && !md.contains("CVE-2099-0011"), md);
        assertEquals(10, md.lines().filter(l -> l.startsWith("- Exception matching no finding: ")).count());
        assertTrue(md.contains("- and 2 more exceptions matching no finding, all of them are in the JSON report"), md);
    }

    @Test
    void theJsonEntriesKeepTheRuleAndPathOfAnEntryAndNullForWhatItDoesNotUse() throws Exception {
        JsonNode entry = json(new JsonReport(), findings(), context(FILE, LocalDate.of(2027, 2, 1)))
                .get("exceptions").get(1);
        assertEquals("sqli", entry.get("rule").asText());
        assertEquals("src/Login.java", entry.get("path").asText());
        assertTrue(entry.get("cve").isNull() && entry.get("package").isNull() && entry.get("version").isNull());
        assertTrue(entry.get("fingerprint").isNull() && entry.get("ticket").isNull());
        assertEquals("B. Name", entry.get("approvedBy").asText());
        assertEquals(1, entry.get("matches").asInt());
    }

    @Test
    void theTextReportCleansTheApproverTheTicketAndAnEntryThatMatchesNothing() throws Exception {
        String hostile = "{\"exceptions\": ["
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"A\\u001b[31m. Name\\u202e\", \"ticket\": \"SEC\\u001b[0m-1\\nforged\","
                + " \"expires\": \"2027-03-31\"},"
                + "{\"cve\": \"CVE-2099-0001\", \"package\": \"lib\\u001b[31m\\nforged\", \"reason\": \"r\","
                + " \"approvedBy\": \"a\", \"expires\": \"2027-12-31\"}]}";
        String text = render(new TextReport(), findings(), context(hostile, LocalDate.of(2027, 2, 1)));
        assertFalse(text.contains("\u001b") || text.contains("\u202e"), text);
        assertTrue(text.contains("accepted until 2027-03-31 by A[31m. Name: r (SEC[0m-1 forged)")
                || text.contains("accepted until 2027-03-31 by A. Name: r (SEC-1 forged)"), text);
        assertFalse(text.lines().anyMatch(l -> l.startsWith("forged")), text);
    }

    @Test
    void aBacktickInTheApproverTheTicketOrAnEntryThatMatchesNothingCannotEndItsCodeSpanInMarkdown() throws Exception {
        // In a span with one backtick on each side, each of these would end it and show an image.
        String hostile = "{\"exceptions\": ["
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"A`![a](https://example.invalid)`\\nB\","
                + " \"ticket\": \"T`![t](https://example.invalid)`\\n1\", \"expires\": \"2027-03-31\"},"
                + "{\"rule\": \"sqli\", \"path\": \"src/Login.java\", \"reason\": \"r\","
                + " \"approvedBy\": \"C`![c](https://example.invalid)`\\nD\", \"expires\": \"2027-01-31\"},"
                + "{\"cve\": \"CVE-2099-0001\", \"package\": \"P`![p](https://example.invalid)`\\nQ\","
                + " \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2027-12-31\"}]}";
        String md = render(new MarkdownReport(), findings(), context(hostile, LocalDate.of(2027, 2, 1)));
        assertTrue(md.contains(" by ``A`![a](https://example.invalid)` B``: `r`,"
                + " ticket ``T`![t](https://example.invalid)` 1``\n"), md);
        assertTrue(md.contains(" (approved by ``C`![c](https://example.invalid)` D``), so this finding"), md);
        assertTrue(md.contains("- Exception matching no finding:"
                + " ``cve CVE-2099-0001, package P`![p](https://example.invalid)` Q``, expires "), md);
    }

    @Test
    void theApproverIsCleanedInTheSarifMessageAndForAnExpiredExceptionInTheTextReport() throws Exception {
        String hostile = "{\"exceptions\": ["
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"A\\u001b\\u202e\\nB\", \"expires\": \"2027-03-31\"},"
                + "{\"rule\": \"sqli\", \"path\": \"src/Login.java\", \"reason\": \"r\","
                + " \"approvedBy\": \"C\\u001b\\u202e\\nD\", \"expires\": \"2027-01-31\"}]}";
        ReportContext context = context(hostile, LocalDate.of(2027, 2, 1));
        String message = json(new SarifReport(), findings(), context).get("runs").get(0).get("results").get(0)
                .get("message").get("text").asText();
        assertTrue(message.endsWith(" Accepted by A B until 2027-03-31: r"), message);
        String text = render(new TextReport(), findings(), context);
        assertTrue(text.contains("     exception expired on 2027-01-31 (approved by C D), so this finding"), text);
    }

    @Test
    void theJsonReportCountsMatchesForEachEntryAndEachAcceptedFindingOnce() throws Exception {
        List<RankedFinding> three = List.of(raisedByKev(), raisedByKev(), code("sqli", Severity.HIGH, false));
        String json = "{\"exceptions\": ["
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"*\", \"reason\": \"r\", \"approvedBy\": \"a\","
                + " \"expires\": \"2027-03-31\"},"
                + "{\"cve\": \"CVE-2021-44228\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"b\", \"expires\": \"2027-06-30\"}]}";
        Exceptions exceptions = Exceptions.apply(file(json), three, Fingerprint.v2WithMerged(three),
                LocalDate.of(2027, 2, 1));
        JsonNode root = json(new JsonReport(), three, new ReportContext(false, null, null, null, 0, null, List.of(),
                Inputs.none(), exceptions));
        assertEquals(2, root.get("exceptions").get(0).get("matches").asInt());
        assertEquals(2, root.get("exceptions").get(1).get("matches").asInt());
        assertEquals(2, root.get("summary").get("exceptions").get("accepted").asInt(),
                "two findings, not the four matches");
        assertEquals("b", root.get("findings").get(0).get("exception").get("approvedBy").asText(),
                "of two exceptions that apply, the one that expires last is shown");
    }

    @Test
    void theJsonReportDoesNotCallAnEntryStaleThatNamesAFindingButCannotAcceptIt() throws Exception {
        Finding both = new Finding("Trivy", "GHSA-aaaa-bbbb-cccc", Severity.HIGH, 7.5,
                "Package: org.example:lib\nInstalled Version: 1.0", new Location("pom.xml", 3), Set.of(),
                Set.of("CVE-2030-0001", "CVE-2030-0002"), false);
        List<RankedFinding> one = List.of(new RankedFinding(both, Severity.HIGH, null, null, null, null, List.of()));
        String json = "{\"exceptions\": ["
                + "{\"cve\": \"CVE-2030-0001\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"},"
                + "{\"cve\": \"CVE-2099-0001\", \"package\": \"org.example:lib\", \"reason\": \"r\","
                + " \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"}]}";
        Exceptions exceptions = Exceptions.apply(file(json), one, Fingerprint.v2WithMerged(one),
                LocalDate.of(2027, 2, 1));
        JsonNode root = json(new JsonReport(), one, new ReportContext(false, null, null, null, 0, null, List.of(),
                Inputs.none(), exceptions));
        JsonNode partial = root.get("exceptions").get(0);
        assertEquals(0, partial.get("matches").asInt());
        assertFalse(partial.get("stale").asBoolean());
        assertTrue(partial.get("partial").asBoolean());
        JsonNode stale = root.get("exceptions").get(1);
        assertTrue(stale.get("stale").asBoolean());
        assertFalse(stale.get("partial").asBoolean());
        assertEquals(1, root.get("summary").get("exceptions").get("stale").asInt());
        assertEquals(1, root.get("summary").get("exceptions").get("partial").asInt());
    }
}
