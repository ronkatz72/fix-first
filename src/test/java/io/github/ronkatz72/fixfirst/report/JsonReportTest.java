package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonReportTest {

    static final String CVE = "CVE-2021-44228";

    /** A HIGH finding raised to CRITICAL by KEV, merged with a second tool's report. */
    static RankedFinding raisedByKev() {
        Finding trivy = new Finding("Trivy", CVE, Severity.HIGH, 7.5, "Package: org.example:lib\nInstalled Version: 1.0",
                new Location("pom.xml", 12), Set.of(), Set.of(CVE), false);
        Finding osv = new Finding("osv-scanner", CVE, Severity.HIGH, 7.4, "Package 'org.example:lib@1.0' is vulnerable",
                new Location("/w/pom.xml", 0), Set.of(), Set.of(CVE), false);
        return new RankedFinding(trivy, Severity.CRITICAL,
                new KevCatalog.Entry(CVE, LocalDate.of(2021, 12, 10), LocalDate.of(2021, 12, 24), true),
                CVE, 0.94358, 0.99963, List.of("in CISA KEV since 2021-12-10, used in ransomware campaigns"),
                List.of(osv));
    }

    static RankedFinding code(String ruleId, Severity severity, boolean suppressed) {
        Finding f = new Finding("Semgrep OSS", ruleId, severity, null, "SQL injection\u001b[31m here",
                new Location("src/Login.java", 42), Set.of("CWE-89"), Set.of(), suppressed);
        return new RankedFinding(f, severity, null, null, null, null, List.of());
    }

    static JsonNode json(ReportFormat format, List<RankedFinding> ranked, ReportContext context) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        format.write(ranked, context, out);
        return new ObjectMapper().readTree(out.toByteArray());
    }

    private static final ReportContext WITH_INTEL = new ReportContext(false,
            new ReportContext.Kev("2026.12.08", 1815), new ReportContext.Epss("2026-12-08", 421025, 0.1));

    @Test
    void groupsDependencyFindingsByPackageAndPointsToThemByFingerprint() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(raisedByKev(), code("sqli", Severity.HIGH, false)), WITH_INTEL);

        JsonNode packages = root.get("packages");
        assertEquals(1, packages.get("schema").asInt());
        assertEquals(1, packages.get("groups").size(), "the code finding is not a package");
        JsonNode group = packages.get("groups").get(0);
        assertEquals("maven", group.get("ecosystem").asText());
        assertEquals("org.example:lib", group.get("name").asText());
        assertEquals("1.0", group.get("version").asText());
        assertEquals("critical", group.get("priority").asText());
        assertEquals(1, group.get("knownExploited").asInt());
        assertEquals(0.94358, group.get("maxEpss").asDouble(), 1e-9);
        assertEquals(1, group.get("byPriority").get("critical").asInt());
        assertEquals(root.get("findings").get(0).get("fingerprints").get("fixFirst/v2").asText(),
                group.get("fingerprints").get(0).asText());
    }

    @Test
    void namesTheFixedVersionsByScannerWithoutClaimingOneFixesThePackage() throws Exception {
        Finding fixed = new Finding("Trivy", CVE, Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version: 1.2, 1.1",
                new Location("pom.xml", 0), Set.of(), Set.of(CVE), false);
        Finding unfixed = new Finding("Trivy", "CVE-2024-0002", Severity.HIGH, null,
                "Package: org.example:lib\nInstalled Version: 1.0\nFixed Version:",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0002"), false);

        JsonNode fixes = json(new JsonReport(), List.of(
                new RankedFinding(fixed, Severity.HIGH, null, null, null, null, List.of()),
                new RankedFinding(unfixed, Severity.HIGH, null, null, null, null, List.of())), WITH_INTEL)
                .get("packages").get("groups").get(0).get("fixedVersions");

        assertEquals(1, fixes.size());
        assertEquals("Trivy", fixes.get(0).get("scanner").asText());
        assertEquals("1.1", fixes.get(0).get("versions").get(0).asText());
        assertEquals("1.2", fixes.get(0).get("versions").get(1).asText());
        assertEquals(1, fixes.get(0).get("findingsWithFix").asInt());
        assertEquals(1, fixes.get(0).get("noFixReported").asInt());
        assertEquals(0, fixes.get(0).get("noInformation").asInt());
    }

    @Test
    void writesAnEmptyPackageSectionWithoutDependencyFindings() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(code("sqli", Severity.HIGH, false)), WITH_INTEL);

        assertEquals(0, root.get("packages").get("groups").size());
    }

    @Test
    void writesSummaryIntelAndRankedFindings() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(raisedByKev(), code("sqli", Severity.HIGH, false)), WITH_INTEL);

        assertEquals("fix-first/1", root.get("format").asText());
        JsonNode summary = root.get("summary");
        assertEquals(2, summary.get("findings").asInt());
        assertEquals(1, summary.get("byPriority").get("critical").asInt());
        assertEquals(1, summary.get("byPriority").get("high").asInt());
        assertEquals(0, summary.get("byPriority").get("info").asInt());
        assertEquals(1, summary.get("knownExploited").asInt());
        assertEquals(1, summary.get("raised").asInt());
        assertEquals(1, summary.get("duplicatesMerged").asInt());
        assertEquals("2026.12.08", root.get("intel").get("kev").get("version").asText());
        assertEquals(0.1, root.get("intel").get("epss").get("threshold").asDouble());

        JsonNode first = root.get("findings").get(0);
        assertEquals(1, first.get("rank").asInt());
        assertEquals("critical", first.get("priority").asText());
        assertEquals("high", first.get("severity").asText());
        assertTrue(first.get("raised").asBoolean());
        assertEquals(12, first.get("location").get("line").asInt());
        assertTrue(first.get("kev").get("ransomware").asBoolean());
        assertEquals("2021-12-10", first.get("kev").get("dateAdded").asText());
        assertEquals(0.94358, first.get("epss").get("score").asDouble());
        assertEquals("[\"Trivy\",\"osv-scanner\"]", first.get("reportedBy").toString());
        JsonNode duplicate = first.get("duplicates").get(0);
        assertEquals("osv-scanner", duplicate.get("tool").asText());
        assertTrue(duplicate.get("location").get("line").isNull());

        JsonNode second = root.get("findings").get(1);
        assertEquals(2, second.get("rank").asInt());
        assertTrue(second.get("score").isNull());
        assertTrue(second.get("kev").isNull());
        assertTrue(second.get("epss").isNull());
        assertEquals("[\"CWE-89\"]", second.get("cwes").toString());
    }

    @Test
    void intelIsNullWhenNoneWasUsed() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(), ReportContext.withoutIntel(false));
        assertTrue(root.get("intel").get("kev").isNull());
        assertTrue(root.get("intel").get("epss").isNull());
        assertEquals(0, root.get("findings").size());
    }

    @Test
    void suppressedFindingsAreCountedAndListedOnlyWhenAskedFor() throws Exception {
        List<RankedFinding> ranked = List.of(code("a", Severity.HIGH, false), code("b", Severity.HIGH, true));

        JsonNode hidden = json(new JsonReport(), ranked, ReportContext.withoutIntel(false));
        assertEquals(1, hidden.get("summary").get("findings").asInt());
        assertEquals(1, hidden.get("summary").get("suppressed").asInt());
        assertFalse(hidden.has("suppressed"));

        JsonNode shown = json(new JsonReport(), ranked, ReportContext.withoutIntel(true));
        assertEquals("b", shown.get("suppressed").get(0).get("ruleId").asText());
        assertFalse(shown.get("suppressed").get(0).has("rank"));
    }

    @Test
    void keepsValuesAsTheScannerGaveThem() throws Exception {
        // JSON is data: control characters are escaped by the JSON encoding, not removed.
        JsonNode root = json(new JsonReport(), List.of(code("a", Severity.HIGH, false)), ReportContext.withoutIntel(false));
        assertEquals("SQL injection\u001b[31m here", root.get("findings").get(0).get("message").asText());
    }

    @Test
    void endsWithANewlineAndLeavesTheStreamOpen() throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream() {
            @Override
            public void close() {
                throw new AssertionError("the report must not close the stream it was given");
            }
        };
        new JsonReport().write(List.of(), ReportContext.withoutIntel(false), out);
        assertTrue(out.toString(java.nio.charset.StandardCharsets.UTF_8).endsWith("}\n"));
    }

    @Test
    void writesOwaspCategoriesPerFindingAndCountsAllTen() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(raisedByKev(), code("sqli", Severity.HIGH, false)), WITH_INTEL);

        JsonNode first = root.get("findings").get(0).get("owaspTop10");
        assertEquals(1, first.size());
        assertEquals("A03:2025", first.get(0).get("id").asText());
        assertEquals("Software Supply Chain Failures", first.get(0).get("name").asText());
        assertEquals("A05:2025", root.get("findings").get(1).get("owaspTop10").get(0).get("id").asText());

        JsonNode counts = root.get("summary").get("owaspTop10");
        assertEquals(11, counts.size(), "all ten categories and none");
        assertEquals(1, counts.get("A03:2025").asInt());
        assertEquals(1, counts.get("A05:2025").asInt());
        assertEquals(0, counts.get("A01:2025").asInt());
        assertEquals(0, counts.get("none").asInt());
    }

    @Test
    void aFindingWithoutACategoryHasAnEmptyListAndCountsAsNone() throws Exception {
        Finding f = new Finding("Checkov", "CKV_AWS_20", Severity.HIGH, null, "public bucket",
                new Location("main.tf", 1), Set.of(), Set.of(), false);
        JsonNode root = json(new JsonReport(),
                List.of(new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of())), WITH_INTEL);

        JsonNode list = root.get("findings").get(0).get("owaspTop10");
        assertTrue(list.isArray());
        assertEquals(0, list.size());
        JsonNode counts = root.get("summary").get("owaspTop10");
        assertEquals(11, counts.size());
        assertEquals(1, counts.get("none").asInt());
        counts.fieldNames().forEachRemaining(k -> {
            if (!k.equals("none")) {
                assertEquals(0, counts.get(k).asInt(), k);
            }
        });
    }

    @Test
    void writesTheSameFingerprintAsTheSarifReport() throws Exception {
        List<RankedFinding> ranked = List.of(raisedByKev(), code("sqli", Severity.HIGH, false));
        JsonNode root = json(new JsonReport(), ranked, WITH_INTEL);
        JsonNode sarif = json(new SarifReport(), ranked, WITH_INTEL);

        for (int i = 0; i < ranked.size(); i++) {
            JsonNode fingerprints = root.get("findings").get(i).get("fingerprints");
            assertEquals(2, fingerprints.size());
            String value = fingerprints.get("fixFirst/v1").asText();
            assertEquals(Fingerprint.v1(ranked.get(i).finding()), value);
            assertEquals(64, value.length(), "SHA-256 in hex");
            assertEquals(64, fingerprints.get("fixFirst/v2").asText().length());
            JsonNode result = sarif.get("runs").get(0).get("results").get(i);
            assertEquals(fingerprints.get("fixFirst/v2").asText(),
                    result.get("partialFingerprints").get("fixFirst/v2").asText());
            assertEquals(1, result.get("partialFingerprints").size(), "one identity for code scanning: v2");
            assertEquals(fingerprints, result.get("properties").get("fingerprints"),
                    "the SARIF properties carry the same values as the JSON report");
        }
    }

    @Test
    void theFingerprintDoesNotDependOnRankOrPriority() throws Exception {
        RankedFinding sqli = code("sqli", Severity.HIGH, false);
        RankedFinding raised = new RankedFinding(sqli.finding(), Severity.CRITICAL, null, null, null, null,
                List.of("raised for the test"));
        JsonNode alone = json(new JsonReport(), List.of(sqli), WITH_INTEL);
        JsonNode second = json(new JsonReport(), List.of(raisedByKev(), raised), WITH_INTEL);

        assertEquals(alone.get("findings").get(0).get("fingerprints"),
                second.get("findings").get(1).get("fingerprints"));
    }

    @Test
    void suppressedFindingsHaveAFingerprintToo() throws Exception {
        JsonNode root = json(new JsonReport(), List.of(code("b", Severity.HIGH, true)), ReportContext.withoutIntel(true));
        assertTrue(root.get("suppressed").get(0).get("fingerprints").has("fixFirst/v1"));
    }

    @Test
    void namesTheVersionOfFixFirst() {
        List<RankedFinding> ranked = List.of(raisedByKev());
        assertEquals("0.3.0",
                JsonReport.report(ranked, ReportContext.withoutIntel(false), "0.3.0").get("fixFirstVersion").asText());
        assertTrue(JsonReport.report(ranked, ReportContext.withoutIntel(false), "").get("fixFirstVersion").isNull(),
                "null when unknown, as in a dev build");
    }

    private static RankedFinding twoCves() {
        Finding f = new Finding("Trivy", "CVE-2021-44228", Severity.HIGH, 7.5,
                "Package: org.example:lib\nInstalled Version: 1.0", new Location("pom.xml", 12), Set.of(),
                Set.of("CVE-2021-44228", "CVE-2022-22965"), false);
        return new RankedFinding(f, Severity.CRITICAL,
                new KevCatalog.Entry("CVE-2021-44228", LocalDate.of(2021, 12, 10), LocalDate.of(2021, 12, 24), true),
                "CVE-2021-44228", 0.9, 0.99, List.of("in CISA KEV"));
    }

    @Test
    void countsEveryKevCveOfAPackageWhenTheCatalogIsAtHand() throws Exception {
        KevCatalog catalog = KevCatalog.load(java.nio.file.Path.of(
                JsonReportTest.class.getResource("/intel/kev.json").toURI()));
        ReportContext context = new ReportContext(false, new ReportContext.Kev("2026.12.08", catalog.size(), catalog),
                new ReportContext.Epss("2026-12-08", 421025, 0.1));

        JsonNode group = json(new JsonReport(), List.of(twoCves()), context).get("packages").get("groups").get(0);

        assertEquals(2, group.get("vulnerabilities").asInt());
        assertEquals(2, group.get("knownExploited").asInt());
    }

    @Test
    void countsTheCveThatRankedAFindingWhenTheContextHasNoCatalog() throws Exception {
        JsonNode group = json(new JsonReport(), List.of(twoCves()), WITH_INTEL).get("packages").get("groups").get(0);

        assertEquals(2, group.get("vulnerabilities").asInt());
        assertEquals(1, group.get("knownExploited").asInt());
    }

    @Test
    void countsTheFindingsOfEachScannerInTheSummary() throws Exception {
        JsonNode byTool = json(new JsonReport(), List.of(raisedByKev(), code("sqli", Severity.HIGH, false)), WITH_INTEL)
                .get("summary").get("byTool");

        // The merged issue was reported by Trivy and by osv-scanner, so it counts for both.
        assertEquals(1, byTool.get("Trivy").asInt());
        assertEquals(1, byTool.get("osv-scanner").asInt());
        assertEquals(1, byTool.get("Semgrep OSS").asInt());
        assertEquals(3, byTool.size());
    }

    @Test
    void theCountsOfTheScannersAddUpToTheFindingsAndTheMergedDuplicates() throws Exception {
        JsonNode summary = json(new JsonReport(), List.of(raisedByKev(), code("sqli", Severity.HIGH, false)), WITH_INTEL)
                .get("summary");

        int total = 0;
        for (JsonNode n : summary.get("byTool")) {
            total += n.asInt();
        }
        assertEquals(summary.get("findings").asInt() + summary.get("duplicatesMerged").asInt(), total);
    }

    @Test
    void countsOnlyTheListedFindingsAndKeepsTheNameOfAScannerAsItIs() throws Exception {
        Finding quiet = new Finding("Quiet", "r9", Severity.HIGH, null, "m", new Location("a.java", 9),
                Set.of(), Set.of(), true);
        Finding odd = new Finding("Evil\u001b[31mTool", "r1", Severity.LOW, null, "m", new Location("a.java", 1),
                Set.of(), Set.of(), false);

        JsonNode byTool = json(new JsonReport(), List.of(
                new RankedFinding(quiet, Severity.HIGH, null, null, null, null, List.of()),
                new RankedFinding(odd, Severity.LOW, null, null, null, null, List.of())), WITH_INTEL)
                .get("summary").get("byTool");

        assertFalse(byTool.has("Quiet"), "a suppressed finding is not listed, so it is not counted");
        assertEquals(1, byTool.get("Evil\u001b[31mTool").asInt());
    }
}
