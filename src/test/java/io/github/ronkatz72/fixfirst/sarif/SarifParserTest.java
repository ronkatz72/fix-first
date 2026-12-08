package io.github.ronkatz72.fixfirst.sarif;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SarifParserTest {

    private final SarifParser parser = new SarifParser();

    static Path fixture(String name) {
        try {
            return Path.of(SarifParserTest.class.getResource("/sarif/" + name).toURI());
        } catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, Finding> byRuleId(List<Finding> findings) {
        return findings.stream().collect(Collectors.toMap(Finding::ruleId, Function.identity()));
    }

    @Test
    void semgrepFindingsUseRuleLevelAndCweTags() throws Exception {
        List<Finding> findings = parser.parse(fixture("semgrep.sarif"));

        assertEquals(2, findings.size());
        Finding sqli = findings.get(0);
        assertEquals("Semgrep OSS", sqli.tool());
        assertEquals("java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli", sqli.ruleId());
        assertEquals(Severity.HIGH, sqli.severity(), "rule defaultConfiguration level 'error' maps to HIGH");
        assertTrue(sqli.securitySeverity().isEmpty());
        assertEquals(new Location("src/main/java/com/example/UserDao.java", 42), sqli.location());
        assertEquals(java.util.Set.of("CWE-89"), sqli.cwes());
        assertTrue(sqli.cves().isEmpty());

        Finding redirect = findings.get(1);
        assertEquals(Severity.MEDIUM, redirect.severity(), "level 'warning' maps to MEDIUM");
        assertEquals(java.util.Set.of("CWE-601"), redirect.cwes());
    }

    @Test
    void trivyFindingsUseSecuritySeverityScore() throws Exception {
        Map<String, Finding> findings = byRuleId(parser.parse(fixture("trivy.sarif")));

        assertEquals(3, findings.size());

        Finding log4shell = findings.get("CVE-2021-44228");
        assertEquals("Trivy", log4shell.tool());
        assertEquals(Severity.CRITICAL, log4shell.severity());
        assertEquals(10.0, log4shell.securitySeverity().getAsDouble());
        assertEquals(java.util.Set.of("CVE-2021-44228"), log4shell.cves());
        assertEquals("pom.xml", log4shell.location().uri());

        assertEquals(Severity.CRITICAL, findings.get("CVE-2022-42889").severity());
        assertEquals(Severity.MEDIUM, findings.get("CVE-2023-34062").severity());
    }

    @Test
    void resolvesRuleByIndexWhenResultHasNoRuleId() throws Exception {
        List<Finding> findings = parser.parse(fixture("rule-index-only.sarif"));

        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals("java/sql-injection", f.ruleId());
        assertEquals(Severity.HIGH, f.severity(), "numeric score 8.8 maps to HIGH");
        assertEquals(java.util.Set.of("CWE-89", "CWE-564"), f.cwes(), "CodeQL zero-padded CWE tags are normalized");
    }

    @Test
    void edgeCasesFallBackToSafeDefaults() throws Exception {
        Map<String, Finding> findings = byRuleId(parser.parse(fixture("edge-cases.sarif")));

        assertEquals(4, findings.size(), "the empty second run contributes nothing");

        Finding noLevel = findings.get("no-level-no-rule");
        assertEquals(Severity.MEDIUM, noLevel.severity(), "SARIF default level is 'warning'");
        assertEquals(Location.UNKNOWN, noLevel.location());

        Finding badScore = findings.get("bad-score");
        assertTrue(badScore.securitySeverity().isEmpty(), "score outside 0-10 is ignored");
        assertEquals(Severity.LOW, badScore.severity());

        Finding notANumber = findings.get("not-a-number");
        assertTrue(notANumber.securitySeverity().isEmpty());
        assertEquals(Severity.HIGH, notANumber.severity());

        assertEquals(Severity.HIGH, findings.get("result-score-wins").severity());
    }

    @Test
    void rejectsInvalidJson() {
        SarifParseException e = assertThrows(SarifParseException.class,
                () -> parser.parse(fixture("broken.sarif")));
        assertTrue(e.getMessage().contains("not valid JSON"), e.getMessage());
    }

    @Test
    void rejectsJsonWithoutRuns() {
        SarifParseException e = assertThrows(SarifParseException.class,
                () -> parser.parse(fixture("not-sarif.json")));
        assertTrue(e.getMessage().contains("runs"), e.getMessage());
    }

    @Test
    void rejectsTopLevelArray() {
        byte[] json = "[1, 2, 3]".getBytes(StandardCharsets.UTF_8);
        assertThrows(SarifParseException.class,
                () -> parser.parse(new ByteArrayInputStream(json), "array.json"));
    }

    @Test
    void rejectsFilesOverTheSizeLimit() {
        SarifParser tiny = new SarifParser(16);
        SarifParseException e = assertThrows(SarifParseException.class,
                () -> tiny.parse(fixture("semgrep.sarif")));
        assertTrue(e.getMessage().contains("too large"), e.getMessage());
    }

    @Test
    void rejectsExcessiveNesting() {
        String deep = "{\"runs\":" + "[".repeat(5_000) + "]".repeat(5_000) + "}";
        byte[] json = deep.getBytes(StandardCharsets.UTF_8);
        assertThrows(SarifParseException.class,
                () -> parser.parse(new ByteArrayInputStream(json), "deep.json"));
    }

    @Test
    void rejectsDirectories(@TempDir Path dir) {
        assertThrows(SarifParseException.class, () -> parser.parse(dir));
    }

    @Test
    void rejectsMissingFile(@TempDir Path dir) {
        assertThrows(SarifParseException.class, () -> parser.parse(dir.resolve("missing.sarif")));
    }

    @Test
    void acceptsMinimalDocument(@TempDir Path dir) throws IOException, SarifParseException {
        Path file = dir.resolve("empty.sarif");
        Files.writeString(file, "{\"version\":\"2.1.0\",\"runs\":[]}");
        assertTrue(parser.parse(file).isEmpty());
    }
}
