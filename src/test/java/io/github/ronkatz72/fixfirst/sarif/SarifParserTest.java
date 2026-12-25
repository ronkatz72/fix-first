package io.github.ronkatz72.fixfirst.sarif;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
    void keepsTheDescriptionOfTheRuleOfAGrypeResult() throws Exception {
        Finding log4j = byRuleId(parser.parse(fixture("grype.sarif"))).get("CVE-2021-44228-log4j-core");

        assertEquals("Version 2.14.1 is affected with an available fix in versions 2.15.0", log4j.ruleDescription());
    }

    @Test
    void dropsARuleDescriptionThatIsLongerThanWhatAFixNeeds() throws Exception {
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"x\",\"rules\":["
                + "{\"id\":\"r\",\"fullDescription\":{\"text\":\"" + "a".repeat(SarifParser.MAX_RULE_DESCRIPTION + 1)
                + "\"}}]}},\"results\":[{\"ruleId\":\"r\",\"message\":{\"text\":\"m\"}}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").get(0);

        assertEquals(null, f.ruleDescription());
    }

    @Test
    void semgrepFindingsUseRuleLevelAndCweTags() throws Exception {
        List<Finding> findings = parser.parse(fixture("semgrep.sarif"));

        assertEquals(2, findings.size());
        Finding sqli = findings.get(0);
        assertEquals("Semgrep OSS", sqli.tool());
        assertEquals("java.lang.security.audit.sqli.jdbc-sqli.jdbc-sqli", sqli.ruleId());
        assertEquals(Severity.HIGH, sqli.severity(), "rule defaultConfiguration level 'error' maps to HIGH");
        assertTrue(sqli.securityScore().isEmpty());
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
        assertEquals(Double.valueOf(10.0), log4shell.securitySeverity());
        assertEquals(java.util.Set.of("CVE-2021-44228"), log4shell.cves());
        assertEquals("pom.xml", log4shell.location().uri());

        assertEquals(Severity.CRITICAL, findings.get("CVE-2022-42889").severity());
        assertEquals(Severity.MEDIUM, findings.get("CVE-2023-34062").severity());
    }

    @Test
    void resolvesRuleByIndexWhenResultHasNoRuleId() throws Exception {
        List<Finding> findings = parser.parse(fixture("codeql-style.sarif"));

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
        assertTrue(badScore.securityScore().isEmpty(), "score outside 0-10 is ignored");
        assertEquals(Severity.LOW, badScore.severity());

        Finding notANumber = findings.get("not-a-number");
        assertTrue(notANumber.securityScore().isEmpty());
        assertEquals(Severity.HIGH, notANumber.severity());

        assertEquals(Severity.HIGH, findings.get("result-score-wins").severity());
    }

    @Test
    void leakedSecretsAreRankedEvenThoughGitleaksGivesNoSeverity() throws Exception {
        List<Finding> findings = parser.parse(fixture("gitleaks.sarif"));

        assertEquals(2, findings.size());
        Finding aws = findings.get(0);
        assertEquals("gitleaks", aws.tool());
        assertEquals("aws-access-token", aws.ruleId());
        assertEquals(Severity.CRITICAL, aws.severity(), "cloud credentials are critical");
        assertTrue(aws.securityScore().isEmpty(), "no score is invented");
        assertTrue(aws.cwes().isEmpty());
        assertEquals(new Location("src/main/resources/application.properties", 12), aws.location());

        assertEquals(Severity.HIGH, findings.get(1).severity(), "any other secret is high");
    }

    @Test
    void secretScannerLevelIsRespectedWhenPresent() throws Exception {
        String json = "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"gitleaks\"}},"
                + "\"results\":[{\"ruleId\":\"aws-access-token\",\"level\":\"note\"}]}]}";
        Finding f = parser.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "inline").get(0);
        assertEquals(Severity.LOW, f.severity(), "we only fill in severity when the scanner gives none");
    }

    @Test
    void secretTagMarksAFindingAsSecretForAnyTool() throws Exception {
        String json = "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"SomeScanner\",\"rules\":["
                + "{\"id\":\"hardcoded-token\",\"properties\":{\"tags\":[\"Secret\"]}}]}},"
                + "\"results\":[{\"ruleId\":\"hardcoded-token\"}]}]}";
        Finding f = parser.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "inline").get(0);
        assertEquals(Severity.HIGH, f.severity());
    }

    @Test
    void nonSecretFindingWithoutSeverityStaysMedium() throws Exception {
        String json = "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"SomeScanner\"}},"
                + "\"results\":[{\"ruleId\":\"aws-config-drift\"}]}]}";
        Finding f = parser.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "inline").get(0);
        assertEquals(Severity.MEDIUM, f.severity(), "an 'aws' rule id alone does not make something a secret");
    }

    @Test
    void checkovSuppressedChecksAreMarkedAndPathsDecoded() throws Exception {
        Map<String, Finding> findings = byRuleId(parser.parse(fixture("checkov.sarif")));

        assertEquals(3, findings.size());
        Finding publicBucket = findings.get("CKV_AWS_20");
        assertEquals("Checkov", publicBucket.tool());
        assertEquals(Severity.HIGH, publicBucket.severity(), "Checkov without a platform key reports failed checks as 'error'");
        assertEquals("infra/storage module/main.tf", publicBucket.location().uri(), "percent-encoded path is decoded");
        assertFalse(publicBucket.suppressed());

        assertTrue(findings.get("CKV_AWS_18").suppressed(), "skip annotation becomes a SARIF suppression");
    }

    @Test
    void checkmarxOneSastAndScaFindings() throws Exception {
        List<Finding> findings = parser.parse(fixture("checkmarx-one.sarif"));

        assertEquals(3, findings.size());
        Finding sqli = findings.get(0);
        assertEquals("Checkmarx One", sqli.tool());
        assertEquals(Severity.CRITICAL, sqli.severity(), "Checkmarx 'critical' is written as security-severity 9.0");
        assertEquals(new Location("src/main/java/com/example/OrderRepository.java", 57), sqli.location(),
                "the primary location is used, not the first step of the data flow");
        assertTrue(sqli.cwes().isEmpty(), "Checkmarx One SARIF does not carry CWE ids");

        assertEquals(Severity.HIGH, findings.get(1).severity());

        Finding sca = findings.get(2);
        assertEquals(java.util.Set.of("CVE-2022-22965"), sca.cves());
        assertEquals(Severity.CRITICAL, sca.severity());
    }

    @ParameterizedTest
    @CsvSource({
            "'',            true",
            "accepted,      true",
            "ACCEPTED,      true",
            "underReview,   false",
            "rejected,      false"
    })
    void suppressionStatus(String status, boolean expected) throws Exception {
        String suppression = status.isEmpty()
                ? "{\"kind\":\"external\"}"
                : "{\"kind\":\"external\",\"status\":\"" + status + "\"}";
        String json = "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"t\"}},"
                + "\"results\":[{\"ruleId\":\"r\",\"suppressions\":[" + suppression + "]}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "inline").get(0);
        assertEquals(expected, f.suppressed());
    }

    @Test
    void emptySuppressionsArrayDoesNotSuppress() throws Exception {
        String json = "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"t\"}},"
                + "\"results\":[{\"ruleId\":\"r\",\"suppressions\":[]}]}]}";
        Finding f = parser.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "inline").get(0);
        assertFalse(f.suppressed());
    }

    @ParameterizedTest
    @CsvSource({
            "infra/storage%20module/main.tf,    infra/storage module/main.tf",
            "file:///home/build/src/App.java,   /home/build/src/App.java",
            "file:///C:/work/pom.xml,           /C:/work/pom.xml",
            "file://server/share/pom.xml,       //server/share/pom.xml",
            "file://SERVER:8080/a%20b/pom.xml,  //SERVER:8080/a b/pom.xml",
            "file://localhost/home/build/App.java, /home/build/App.java",
            "//server/share/pom.xml,            //server/share/pom.xml",
            "src/main/App.java,                 src/main/App.java",
            "https://example.com/App.java,      https://example.com/App.java",
            "not a valid uri.java,              not a valid uri.java"
    })
    void decodesLocationUris(String raw, String expected) {
        assertEquals(expected, SarifParser.decodeUri(raw));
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
    void rejectsAStreamOverTheSizeLimitWhileReadingIt() throws Exception {
        // Valid SARIF, padded past Jackson's read buffer: only the byte count is wrong.
        String json = "{\"runs\":[]" + " ".repeat(100_000) + "}";
        SarifParser small = new SarifParser(10_000);
        SarifParseException e = assertThrows(SarifParseException.class,
                () -> small.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "stdin"));
        assertTrue(e.getMessage().startsWith("stdin is over a limit of the parser"), e.getMessage());
        assertTrue(new SarifParser(200_000)
                .parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "stdin").isEmpty(),
                "the same document is read under a higher limit");
    }

    @Test
    void rejectsExcessiveNesting() {
        String deep = "{\"runs\":" + "[".repeat(5_000) + "]".repeat(5_000) + "}";
        byte[] json = deep.getBytes(StandardCharsets.UTF_8);
        SarifParseException e = assertThrows(SarifParseException.class,
                () -> parser.parse(new ByteArrayInputStream(json), "deep.json"));
        assertTrue(e.getMessage().startsWith("deep.json is over a limit of the parser"), e.getMessage());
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

    private SarifParseException rejects(String json) {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        return assertThrows(SarifParseException.class,
                () -> parser.parse(new ByteArrayInputStream(bytes), "scan.sarif"));
    }

    @Test
    void rejectsAnEmptyFile() {
        assertEquals("scan.sarif is empty", rejects("").getMessage());
        assertEquals("scan.sarif is empty", rejects("  \n ").getMessage());
    }

    @Test
    void rejectsResultsThatAreNotAnArray() {
        // Silently reading this as "no findings" would make the scan look clean.
        SarifParseException e = rejects("{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"x\"}},\"results\":\"nope\"}]}");
        assertEquals("scan.sarif, run 1: \"results\" is not an array", e.getMessage());
    }

    @Test
    void rejectsRunsAndResultsThatAreNotObjects() {
        assertEquals("scan.sarif, run 2 is not a JSON object",
                rejects("{\"runs\":[{\"results\":[]}, 42]}").getMessage());
        assertEquals("scan.sarif, run 1, result 2 is not a JSON object",
                rejects("{\"runs\":[{\"results\":[{\"ruleId\":\"a\"}, \"b\"]}]}").getMessage());
    }

    @Test
    void acceptsRunsWithoutResults() throws SarifParseException {
        // Valid SARIF: absent or null results mean the tool reported none.
        byte[] json = "{\"runs\":[{\"tool\":{\"driver\":{\"name\":\"x\"}}}, {\"results\":null}]}"
                .getBytes(StandardCharsets.UTF_8);
        assertTrue(parser.parse(new ByteArrayInputStream(json), "scan.sarif").isEmpty());
    }

    @Test
    void namesAFixFirstJsonReportForWhatItIs() {
        assertEquals("scan.sarif is a fix-first JSON report, not scanner output in SARIF",
                rejects("{\"format\":\"fix-first/1\",\"summary\":{},\"findings\":[]}").getMessage());
    }

    private Finding only(String json) throws SarifParseException {
        List<Finding> findings = parser.parse(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)), "scan.sarif");
        assertEquals(1, findings.size());
        return findings.get(0);
    }

    @Test
    void takesTheCveFromTheRuleIdNotFromOtherCvesTheMessageMentions() throws SarifParseException {
        // Trivy's own text for CVE-2021-45046 mentions CVE-2021-44228; ranking it by that CVE's
        // KEV entry or EPSS would be ranking it by another vulnerability.
        Finding f = only("""
                {"runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"CVE-2021-45046",
                  "shortDescription":{"text":"log4j-core: incomplete fix for CVE-2021-44228"}}]}},
                  "results":[{"ruleId":"CVE-2021-45046","message":{"text":"Package: org.apache.logging.log4j:log4j-core\\nInstalled Version: 2.14.1\\nVulnerability CVE-2021-45046\\nIt was found that the fix to address CVE-2021-44228 was incomplete"}}]}]}""");
        assertEquals(Set.of("CVE-2021-45046"), f.cves());
    }

    @Test
    void readsTheCveFromTheMessageWhenNothingElseNamesOne() throws SarifParseException {
        Finding f = only("""
                {"runs":[{"tool":{"driver":{"name":"osv-scanner"}},
                  "results":[{"ruleId":"GHSA-jfh8-c2jp-5v3q","message":{"text":
                  "Package 'org.apache.logging.log4j:log4j-core@2.14.1' is vulnerable to 'GHSA-jfh8-c2jp-5v3q' (also known as 'CVE-2021-44228')."}}]}]}""");
        assertEquals(Set.of("CVE-2021-44228"), f.cves());
    }

    @Test
    void takesCwesFromTagsNotFromTheMessage() throws SarifParseException {
        Finding f = only("""
                {"runs":[{"tool":{"driver":{"name":"Semgrep OSS","rules":[{"id":"sqli",
                  "properties":{"tags":["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"]}}]}},
                  "results":[{"ruleId":"sqli","message":{"text":"SQL injection; unlike CWE-79, this reaches the database"}}]}]}""");
        assertEquals(Set.of("CWE-89"), f.cwes());
    }

    @Test
    void readsTheCweFromTheMessageWhenNothingElseNamesOne() throws SarifParseException {
        Finding f = only("""
                {"runs":[{"tool":{"driver":{"name":"scanner","rules":[{"id":"sqli"}]}},
                  "results":[{"ruleId":"sqli","message":{"text":"SQL injection (CWE-89) in the order query"}}]}]}""");
        assertEquals(Set.of("CWE-89"), f.cwes());
    }

    private static String scannerFingerprintOf(String resultJson) throws Exception {
        return SarifParser.scannerFingerprint(new com.fasterxml.jackson.databind.ObjectMapper().readTree(resultJson));
    }

    @Test
    void readsCodeQlsLineHashAsTheScannersFingerprint() throws Exception {
        Finding f = parser.parse(fixture("checkmarx-one.sarif")).stream()
                .filter(x -> x.scannerFingerprint() != null).findFirst().orElseThrow();
        assertEquals("primaryLocationLineHash=a1b2c3d4e5f60718", f.scannerFingerprint());
    }

    @Test
    void ignoresGitleaksCommitDetailsInPartialFingerprints() throws Exception {
        // Commit, author, email and date describe the commit, not the finding.
        parser.parse(fixture("gitleaks.sarif")).forEach(f -> assertEquals(null, f.scannerFingerprint()));
    }

    @Test
    void readsTheSarifFingerprintsObjectSortedByKey() throws Exception {
        assertEquals("a/v1=1;matchBasedId/v1=abc",
                scannerFingerprintOf("{\"fingerprints\": {\"matchBasedId/v1\": \"abc\", \"a/v1\": \"1\"}}"));
        assertEquals("primaryLocationLineHash=h:1", scannerFingerprintOf(
                "{\"partialFingerprints\": {\"primaryLocationLineHash\": \"h:1\"}, \"fingerprints\": {\"x\": \"y\"}}"),
                "the line hash comes first");
    }

    @Test
    void ignoresScannerFingerprintsThatAreNotTextOrTooLong() throws Exception {
        String tooLong = "x".repeat(SarifParser.MAX_FINGERPRINT_LENGTH + 1);
        assertEquals(null, scannerFingerprintOf("{\"fingerprints\": {\"a\": 1, \"b\": {}}}"));
        assertEquals(null, scannerFingerprintOf("{\"partialFingerprints\": {\"primaryLocationLineHash\": \"" + tooLong + "\"}}"));
        assertEquals(null, scannerFingerprintOf("{\"fingerprints\": \"not an object\"}"));
    }

    @Test
    void takesTheAliasesOfAnOsvScannerResultFromItsRuleAndItsMessage() throws Exception {
        Finding log4j = byRuleId(parser.parse(fixture("osv-scanner.sarif"))).get("CVE-2021-44228");

        assertEquals(Set.of("CVE-2021-44228", "GHSA-JFH8-C2JP-5V3Q"), log4j.aliases());
    }

    @Test
    void takesAGhsaIdFromTheRuleIdOfAGrypeResultThatNamesItAfterAnAdvisory() throws Exception {
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Grype\",\"rules\":["
                + "{\"id\":\"GHSA-jfh8-c2jp-5v3q-log4j-core\"}]}},\"results\":[{"
                + "\"ruleId\":\"GHSA-jfh8-c2jp-5v3q-log4j-core\",\"message\":{\"text\":\"m\"}}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").get(0);

        assertEquals(Set.of("GHSA-JFH8-C2JP-5V3Q"), f.aliases());
        assertTrue(f.cves().isEmpty());
    }

    @Test
    void readsEveryIdOfAnAlsoKnownAsListInAMessage() throws Exception {
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"osv-scanner\",\"rules\":["
                + "{\"id\":\"PYSEC-2022-1\"}]}},\"results\":[{\"ruleId\":\"PYSEC-2022-1\",\"message\":{\"text\":"
                + "\"Package 'x@1' is vulnerable to 'PYSEC-2022-1' (also known as 'CVE-2022-0001', 'GHSA-599f-7c49-w659').\"}}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").get(0);

        assertEquals(Set.of("CVE-2022-0001", "GHSA-599F-7C49-W659"), f.aliases());
    }

    @Test
    void doesNotTakeAnAliasFromAMessageThatOnlyMentionsAnotherVulnerability() throws Exception {
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Trivy\",\"rules\":["
                + "{\"id\":\"CVE-2021-45046\"}]}},\"results\":[{\"ruleId\":\"CVE-2021-45046\",\"message\":{\"text\":"
                + "\"An incomplete fix for CVE-2021-44228, see GHSA-jfh8-c2jp-5v3q\"}}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").get(0);

        assertTrue(f.aliases().isEmpty(), f.aliases().toString());
    }

    @Test
    void ignoresDeprecatedIdsThatAreNotIdentifiersAndKeepsAtMostAFewDozen() throws Exception {
        StringBuilder ids = new StringBuilder("\"not an id\",\"x\"");
        for (int i = 0; i < 100; i++) {
            ids.append(",\"OSV-2022-").append(1000 + i).append("\"");
        }
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"osv-scanner\",\"rules\":["
                + "{\"id\":\"r\",\"deprecatedIds\":[" + ids + "]}]}},\"results\":[{\"ruleId\":\"r\","
                + "\"message\":{\"text\":\"m\"}}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").get(0);

        assertEquals(SarifParser.MAX_ALIASES, f.aliases().size());
        assertFalse(f.aliases().contains("NOT AN ID"));
    }

    @Test
    void keepsAtMostAFewDozenAliasesAlsoWhenTheyAreAllInTheTags() throws Exception {
        StringBuilder tags = new StringBuilder();
        String alphabet = "23456789";
        for (int i = 0; i < 64; i++) {
            tags.append(i == 0 ? "" : ",").append("\"GHSA-2222-2222-22")
                    .append(alphabet.charAt(i / 8)).append(alphabet.charAt(i % 8)).append("\"");
        }
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Trivy\",\"rules\":["
                + "{\"id\":\"r\",\"properties\":{\"tags\":[" + tags + "]}}]}},\"results\":[{\"ruleId\":\"r\","
                + "\"message\":{\"text\":\"m\"}}]}]}";

        Finding f = parser.parse(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").get(0);

        assertEquals(SarifParser.MAX_ALIASES, f.aliases().size());
    }
}
