package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.JsonNode;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static io.github.ronkatz72.fixfirst.report.JsonReportTest.code;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.json;
import static io.github.ronkatz72.fixfirst.report.JsonReportTest.raisedByKev;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SarifReportTest {

    private static JsonNode run(List<RankedFinding> ranked, boolean includeSuppressed) throws Exception {
        JsonNode root = json(new SarifReport(), ranked, ReportContext.withoutIntel(includeSuppressed));
        assertEquals("2.1.0", root.get("version").asText());
        return root.get("runs").get(0);
    }

    @Test
    void labelsAFindingRaisedByKevAsCriticalWhateverTheScannerSaid() throws Exception {
        JsonNode run = run(List.of(raisedByKev()), false);

        JsonNode rule = run.get("tool").get("driver").get("rules").get(0);
        // The scanner said 7.5 (high); GitHub must show it as critical.
        assertEquals("9.5", rule.get("properties").get("security-severity").asText());
        JsonNode result = run.get("results").get(0);
        assertEquals("error", result.get("level").asText());
        assertEquals(0, result.get("ruleIndex").asInt());
        String message = result.get("message").get("text").asText();
        assertTrue(message.startsWith("Package: org.example:lib"), message);
        assertTrue(message.contains("fix-first: critical (raised from high). In CISA KEV since 2021-12-10,"
                + " used in ransomware campaigns. Reported by Trivy, osv-scanner."), message);
        assertEquals("pom.xml", result.get("locations").get(0).get("physicalLocation")
                .get("artifactLocation").get("uri").asText());
        assertEquals(12, result.get("locations").get(0).get("physicalLocation").get("region").get("startLine").asInt());
        assertEquals("critical", result.get("properties").get("priority").asText());
        assertEquals(64, result.get("partialFingerprints").get(Fingerprint.V2).asText().length());
    }

    @Test
    void keepsTheScannersScoreWhenItIsInThePriorityBand() {
        Finding f = new Finding("Trivy", "CVE-1", Severity.CRITICAL, 9.8, "m", new Location("a", 1),
                Set.of(), Set.of("CVE-1"), false);
        assertEquals(Optional.of("9.8"), SarifReport.securitySeverity(
                new RankedFinding(f, Severity.CRITICAL, null, null, null, null, List.of())));
        assertEquals(Optional.empty(), SarifReport.securitySeverity(
                new RankedFinding(f, Severity.INFO, null, null, null, null, List.of())));
    }

    @Test
    void splitsARuleWhoseFindingsEndUpWithDifferentPriorities() throws Exception {
        JsonNode run = run(List.of(code("sqli", Severity.HIGH, false), code("sqli", Severity.MEDIUM, false)), false);

        JsonNode rules = run.get("tool").get("driver").get("rules");
        assertEquals(2, rules.size());
        assertEquals("sqli/high", rules.get(0).get("id").asText());
        assertEquals("sqli/medium", rules.get(1).get("id").asText());
        assertEquals("sqli/medium", run.get("results").get(1).get("ruleId").asText());
        assertEquals(1, run.get("results").get(1).get("ruleIndex").asInt());
        assertEquals("warning", run.get("results").get(1).get("level").asText());
    }

    @Test
    void tagsCwesTheWayGithubShowsThemAndTheOwaspCategory() throws Exception {
        JsonNode rule = run(List.of(code("sqli", Severity.HIGH, false)), false)
                .get("tool").get("driver").get("rules").get(0);
        assertEquals("[\"security\",\"external/cwe/cwe-89\",\"owasp/A05:2025\"]",
                rule.get("properties").get("tags").toString());
    }

    @Test
    void marksSuppressedFindingsAndListsThemOnlyWhenAskedFor() throws Exception {
        List<RankedFinding> ranked = List.of(code("a", Severity.HIGH, false), code("b", Severity.HIGH, true));
        assertEquals(1, run(ranked, false).get("results").size());

        JsonNode results = run(ranked, true).get("results");
        assertEquals(2, results.size());
        assertFalse(results.get(0).has("suppressions"));
        assertEquals("accepted", results.get(1).get("suppressions").get(0).get("status").asText());
    }

    @ParameterizedTest
    @CsvSource({
            "src/Login.java,          src/Login.java",
            "src/My File.java,        src/My%20File.java",
            "src\\win\\File.java,     src/win/File.java",
            "/home/runner/pom.xml,    /home/runner/pom.xml",
            "C:\\work\\pom.xml,       /C:/work/pom.xml",
            "src/100%.java,           src/100%25.java"
    })
    void writesPathsAsUriReferences(String path, String uri) {
        assertEquals(Optional.of(uri), SarifReport.uri(path));
    }

    @Test
    void noLocationWhenThereIsNoPath() throws Exception {
        Finding f = new Finding("t", "r", Severity.HIGH, null, "m", Location.UNKNOWN, Set.of(), Set.of(), false);
        JsonNode result = run(List.of(new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of())), false)
                .get("results").get(0);
        assertFalse(result.has("locations"));
    }

    @Test
    void canBeReadBackByOurOwnParserWithThePriorityAsSeverity() throws Exception {
        List<RankedFinding> ranked = List.of(raisedByKev(), code("sqli", Severity.HIGH, false),
                code("weak-hash", Severity.MEDIUM, false));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        new SarifReport().write(ranked, ReportContext.withoutIntel(false), out);

        List<Finding> back = new SarifParser().parse(new ByteArrayInputStream(out.toByteArray()), "fix-first.sarif");

        assertEquals(3, back.size());
        for (int i = 0; i < ranked.size(); i++) {
            assertEquals("fix-first", back.get(i).tool());
            assertEquals(ranked.get(i).priority(), back.get(i).severity(), back.get(i).ruleId());
            assertEquals(ranked.get(i).finding().location(), back.get(i).location());
            assertEquals(ranked.get(i).finding().cves(), back.get(i).cves());
            assertEquals(ranked.get(i).finding().cwes(), back.get(i).cwes());
        }
    }

    private static JsonNode driver(String version) {
        return SarifReport.sarif(List.of(), ReportContext.withoutIntel(false), version)
                .get("runs").get(0).get("tool").get("driver");
    }

    @Test
    void writesTheVersionAsSemanticVersionOnly() {
        JsonNode driver = driver("0.1.0");
        assertEquals("0.1.0", driver.get("semanticVersion").asText());
        // One version field is enough; "version" is SARIF's free-form alternative.
        assertFalse(driver.has("version"), driver.toString());
    }

    @Test
    void leavesTheVersionOutWhenThereIsNone() {
        // Under "mvn test" there is no jar manifest, so no Implementation-Version: no version
        // field at all, rather than an empty or null one.
        JsonNode driver = driver("");
        assertEquals("fix-first", driver.get("name").asText());
        assertFalse(driver.has("semanticVersion"), driver.toString());
        assertFalse(driver.has("version"), driver.toString());
    }

    @Test
    void namesTheScannerInEveryMessageAndExplainsTheSeverityInTheRuleHelp() throws Exception {
        JsonNode run = run(List.of(code("sqli", Severity.HIGH, false)), false);

        String message = run.get("results").get(0).get("message").get("text").asText();
        assertTrue(message.endsWith("fix-first: high. Found by Semgrep OSS."), message);

        String help = run.get("tool").get("driver").get("rules").get(0).get("help").get("text").asText();
        assertTrue(help.startsWith("Rule sqli of Semgrep OSS, ranked by fix-first."), help);
        assertTrue(help.contains("#how-priority-is-decided"), help);
    }

    @Test
    void explainsAFindingThatWasNotRaisedButHasAReason() {
        // Critical already, and in KEV: a reason, but nothing was raised.
        Finding f = new Finding("Trivy", "CVE-2021-44228", Severity.CRITICAL, 10.0, "Package: log4j-core",
                new Location("pom.xml", 24), Set.of(), Set.of("CVE-2021-44228"), false);
        RankedFinding r = new RankedFinding(f, Severity.CRITICAL, null, null, null, null,
                List.of("in CISA KEV since 2021-12-10, used in ransomware campaigns"));

        assertEquals("Package: log4j-core\n\nfix-first: critical. In CISA KEV since 2021-12-10,"
                + " used in ransomware campaigns. Found by Trivy.", SarifReport.message(r));
    }

    @Test
    void aRuleWithoutACategoryHasNoOwaspTag() throws Exception {
        Finding f = new Finding("Checkov", "CKV_AWS_20", Severity.HIGH, null, "public bucket",
                new Location("main.tf", 1), Set.of(), Set.of(), false);
        JsonNode run = run(List.of(new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of())), false);
        assertEquals("[\"security\"]", run.get("tool").get("driver").get("rules").get(0)
                .get("properties").get("tags").toString());
        assertEquals("[]", run.get("results").get(0).get("properties").get("owaspTop10").toString());
    }

    @Test
    void splitRulesEachCarryTheirOwaspTag() throws Exception {
        JsonNode rules = run(List.of(code("sqli", Severity.HIGH, false), code("sqli", Severity.MEDIUM, false)), false)
                .get("tool").get("driver").get("rules");
        assertEquals(2, rules.size());
        for (JsonNode rule : rules) {
            assertEquals("[\"security\",\"external/cwe/cwe-89\",\"owasp/A05:2025\"]",
                    rule.get("properties").get("tags").toString(), rule.get("id").asText());
        }
    }

    /**
     * Two scanners report the same CVE for different versions, so the reports are not merged but
     * share the scanner's rule id. Each scanner gets its own rule, so a rule's tags, help and
     * severity describe only its own results, whichever scanner comes first.
     */
    @Test
    void eachScannerGetsItsOwnRuleWhenTwoScannersUseTheSameRuleId() throws Exception {
        RankedFinding t = sharedCve("Trivy", Set.of(), Severity.MEDIUM, 5.3);
        RankedFinding o = sharedCve("osv-scanner", Set.of("CWE-22"), Severity.MEDIUM, 5.3);
        for (List<RankedFinding> order : List.of(List.of(t, o), List.of(o, t))) {
            JsonNode run = run(order, false);
            JsonNode rules = run.get("tool").get("driver").get("rules");
            assertEquals(2, rules.size());
            JsonNode trivyRule = ruleNamed(rules, "Trivy/CVE-2023-34062");
            JsonNode osvRule = ruleNamed(rules, "osv-scanner/CVE-2023-34062");
            assertEquals("[\"security\",\"owasp/A03:2025\"]", trivyRule.get("properties").get("tags").toString());
            assertEquals("[\"security\",\"external/cwe/cwe-22\",\"owasp/A01:2025\",\"owasp/A03:2025\"]",
                    osvRule.get("properties").get("tags").toString());
            assertTrue(trivyRule.get("help").get("text").asText().startsWith("Rule CVE-2023-34062 of Trivy,"));
            assertTrue(osvRule.get("help").get("text").asText().startsWith("Rule CVE-2023-34062 of osv-scanner,"));
            for (JsonNode result : run.get("results")) {
                String tool = result.get("message").get("text").asText().contains("Found by osv-scanner")
                        ? "osv-scanner" : "Trivy";
                assertEquals(tool + "/CVE-2023-34062", result.get("ruleId").asText());
                assertEquals(rules.get(result.get("ruleIndex").asInt()).get("id").asText(),
                        result.get("ruleId").asText());
            }
        }
    }

    @Test
    void eachScannerKeepsItsOwnSecuritySeverityWhenTheyShareARuleId() throws Exception {
        RankedFinding t = sharedCve("Trivy", Set.of(), Severity.CRITICAL, 9.8);
        RankedFinding o = sharedCve("osv-scanner", Set.of(), Severity.LOW, 3.1);

        JsonNode rules = run(List.of(t, o), false).get("tool").get("driver").get("rules");

        assertEquals("9.8", ruleNamed(rules, "Trivy/CVE-2023-34062").get("properties").get("security-severity").asText());
        assertEquals("3.1", ruleNamed(rules, "osv-scanner/CVE-2023-34062").get("properties").get("security-severity").asText());
    }

    @Test
    void aRuleUsedByOneScannerKeepsItsPlainId() throws Exception {
        JsonNode run = run(List.of(sharedCve("Trivy", Set.of(), Severity.MEDIUM, 5.3)), false);

        assertEquals("CVE-2023-34062", run.get("tool").get("driver").get("rules").get(0).get("id").asText());
        assertEquals("CVE-2023-34062", run.get("results").get(0).get("ruleId").asText());
    }

    @Test
    void aScannersRuleIsStillSplitByPriorityWhenTwoScannersShareTheRuleId() throws Exception {
        RankedFinding high = sharedCve("Trivy", Set.of(), Severity.HIGH, 8.0);
        RankedFinding medium = sharedCve("Trivy", Set.of(), Severity.MEDIUM, 5.0);
        RankedFinding other = sharedCve("osv-scanner", Set.of(), Severity.HIGH, 8.0);

        JsonNode rules = run(List.of(high, medium, other), false).get("tool").get("driver").get("rules");

        List<String> ids = new ArrayList<>();
        rules.forEach(rule -> ids.add(rule.get("id").asText()));
        assertEquals(List.of("Trivy/CVE-2023-34062/high", "Trivy/CVE-2023-34062/medium",
                "osv-scanner/CVE-2023-34062"), ids);
    }

    @Test
    void writesWhitespaceInAScannersNameAsADashInTheRuleId() throws Exception {
        RankedFinding a = sharedCve("Semgrep OSS", Set.of(), Severity.MEDIUM, 5.3);
        RankedFinding b = sharedCve("Trivy", Set.of(), Severity.MEDIUM, 5.3);

        JsonNode rules = run(List.of(a, b), false).get("tool").get("driver").get("rules");

        assertEquals("Semgrep-OSS/CVE-2023-34062", rules.get(0).get("id").asText());
        assertTrue(rules.get(0).get("help").get("text").asText().startsWith("Rule CVE-2023-34062 of Semgrep OSS,"));
    }

    private static RankedFinding sharedCve(String tool, Set<String> cwes, Severity severity, double score) {
        String cve = "CVE-2023-34062";
        Finding f = new Finding(tool, cve, severity, score,
                "Package: io.projectreactor.netty:reactor-netty-http\nInstalled Version: 1.1.12",
                new Location("pom.xml", 1), cwes, Set.of(cve), false);
        return new RankedFinding(f, severity, null, null, null, null, List.of());
    }

    private static JsonNode ruleNamed(JsonNode rules, String id) {
        for (JsonNode rule : rules) {
            if (rule.get("id").asText().equals(id)) {
                return rule;
            }
        }
        throw new AssertionError("no rule " + id + " in " + rules);
    }

    /**
     * Code scanning keeps each alert's identity and history by partialFingerprints. Changing the
     * key or the value resets every uploaded alert, so this pins both: only fixFirst/v2, with
     * the same value as Fingerprint.v2, and v1 only in the properties.
     */
    @Test
    void codeScanningIdentityIsFixFirstV2Only() throws Exception {
        List<RankedFinding> ranked = List.of(raisedByKev(), code("sqli", Severity.HIGH, false));
        JsonNode results = run(ranked, false).get("results");
        Map<Finding, String> v2 = Fingerprint.v2(ranked.stream().map(RankedFinding::finding).toList());

        for (int i = 0; i < ranked.size(); i++) {
            Finding f = ranked.get(i).finding();
            JsonNode result = results.get(i);
            JsonNode partial = result.get("partialFingerprints");
            List<String> keys = new ArrayList<>();
            partial.fieldNames().forEachRemaining(keys::add);

            assertEquals(List.of(Fingerprint.V2), keys);
            assertFalse(partial.has(Fingerprint.V1), "v1 must not be what code scanning matches on");
            assertEquals(v2.get(f), partial.get(Fingerprint.V2).asText());

            JsonNode properties = result.get("properties").get("fingerprints");
            assertEquals(Fingerprint.v1(f), properties.get(Fingerprint.V1).asText());
            assertEquals(v2.get(f), properties.get(Fingerprint.V2).asText());
        }
    }

    @Test
    void aCodeAlertKeepsItsIdentityWhenALineIsAddedAboveIt() throws Exception {
        Finding before = new Finding("Semgrep OSS", "sqli", Severity.HIGH, null, "SQL injection",
                new Location("src/Login.java", 42), Set.of("CWE-89"), Set.of(), false);
        Finding after = new Finding("Semgrep OSS", "sqli", Severity.HIGH, null, "SQL injection",
                new Location("src/Login.java", 43), Set.of("CWE-89"), Set.of(), false);

        String was = run(List.of(new RankedFinding(before, Severity.HIGH, null, null, null, null, List.of())), false).get("results").get(0)
                .get("partialFingerprints").get(Fingerprint.V2).asText();
        String is = run(List.of(new RankedFinding(after, Severity.HIGH, null, null, null, null, List.of())), false).get("results").get(0)
                .get("partialFingerprints").get(Fingerprint.V2).asText();

        assertEquals(was, is);
    }
}
