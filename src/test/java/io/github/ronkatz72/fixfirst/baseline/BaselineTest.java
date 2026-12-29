package io.github.ronkatz72.fixfirst.baseline;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.report.ReportContext;
import io.github.ronkatz72.fixfirst.report.ReportFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BaselineTest {

    @TempDir
    Path dir;

    private static Finding dependency(String cve, String pkg, String version, String manifest) {
        return new Finding("Trivy", cve, Severity.HIGH, 7.5,
                "Package: " + pkg + "\nInstalled Version: " + version,
                new Location(manifest, 3), Set.of(), Set.of(cve), false);
    }

    private static Finding code(String message, int line, boolean suppressed) {
        return new Finding("Semgrep OSS", "sqli", Severity.HIGH, null, message,
                new Location("src/Orders.java", line), Set.of("CWE-89"), Set.of(), suppressed);
    }

    private static List<RankedFinding> ranked(Finding... findings) {
        return List.of(findings).stream()
                .map(f -> new RankedFinding(f, f.severity(), null, null, null, null, List.of()))
                .toList();
    }

    /** With a priority of its own, and optionally an entry in CISA KEV. */
    private static RankedFinding at(Finding f, Severity priority, boolean kev) {
        KevCatalog.Entry entry = kev
                ? new KevCatalog.Entry(f.ruleId(), LocalDate.of(2030, 1, 1), LocalDate.of(2030, 2, 1), false)
                : null;
        return new RankedFinding(f, priority, entry, null, null, null, List.of());
    }

    private Path reportOf(ReportContext context, List<RankedFinding> ranked) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ReportFormat.named("json").orElseThrow().write(ranked, context, out);
        return Files.write(dir.resolve("baseline.json"), out.toByteArray());
    }

    private Path report(ReportContext context, Finding... findings) throws Exception {
        return reportOf(context, ranked(findings));
    }

    private Baseline baselineAt(RankedFinding... findings) throws Exception {
        return Baseline.load(reportOf(ReportContext.withoutIntel(false), List.of(findings)));
    }

    private static int fixed(Baseline baseline, Finding... now) {
        return baseline.fixed(ranked(now), Fingerprint.v2(List.of(now)));
    }

    private Baseline baselineOf(Finding... findings) throws Exception {
        return Baseline.load(report(ReportContext.withoutIntel(false), findings));
    }

    private static Baseline.State state(Baseline baseline, Finding f) {
        return state(baseline, ranked(f).get(0));
    }

    private static Baseline.State state(Baseline baseline, RankedFinding r) {
        return baseline.stateOf(r, Fingerprint.v2(List.of(r.finding())).get(r.finding()));
    }

    @Test
    void aDependencyThatWasAlreadyThereIsUnchanged() throws Exception {
        Finding f = dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml");
        assertEquals(Baseline.State.UNCHANGED, state(baselineOf(f), f));
    }

    @Test
    void aFileUriAndAPlainPathNameTheSameManifest() throws Exception {
        Baseline baseline = baselineOf(dependency("CVE-2030-0001", "org.example:lib", "1.0", "file:///pom.xml"));
        Finding now = dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml");

        assertEquals(Baseline.State.UNCHANGED, state(baseline, now));
    }

    @Test
    void aManifestInADirectoryIsNotTheOneInTheRootEvenWithAFileUri() throws Exception {
        Baseline baseline = baselineOf(dependency("CVE-2030-0001", "org.example:lib", "1.0", "file:///pom.xml"));
        Finding now = dependency("CVE-2030-0001", "org.example:lib", "1.0", "file:///module/pom.xml");

        assertEquals(Baseline.State.NEW, state(baseline, now));
    }

    @Test
    void aNewCveForAPackageThatWasThereIsDisclosedRatherThanNew() throws Exception {
        Baseline baseline = baselineOf(dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"));
        assertEquals(Baseline.State.DISCLOSED,
                state(baseline, dependency("CVE-2030-0002", "org.example:lib", "1.0", "pom.xml")));
    }

    @Test
    void anotherNameVersionOrManifestIsNew() throws Exception {
        Baseline baseline = baselineOf(dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"));
        for (Finding f : List.of(
                dependency("CVE-2030-0001", "org.example:other", "1.0", "pom.xml"),
                dependency("CVE-2030-0001", "org.example:lib", "1.1", "pom.xml"),
                dependency("CVE-2030-0001", "org.example:lib", "1.0", "module/pom.xml"))) {
            assertEquals(Baseline.State.NEW, state(baseline, f), f.message() + " " + f.location());
        }
    }

    @Test
    void aLeadingSlashAndAMissingMavenGroupDoNotMakeAPackageNew() throws Exception {
        Baseline baseline = baselineOf(dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"));
        assertEquals(Baseline.State.UNCHANGED,
                state(baseline, dependency("CVE-2030-0001", "lib", "1.0", "/pom.xml")));
    }

    @Test
    void theOldMessageIsNotParsedAgain() throws Exception {
        Path file = report(ReportContext.withoutIntel(false),
                dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"));
        String reworded = Files.readString(file).replace("Installed Version", "Version found");
        Files.writeString(file, reworded);
        assertEquals(Baseline.State.UNCHANGED, state(Baseline.load(file),
                dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml")));
    }

    @Test
    void aCodeFindingThatOnlyMovedDownIsUnchanged() throws Exception {
        Baseline baseline = baselineOf(code("query built from input", 10, false));
        assertEquals(Baseline.State.UNCHANGED, state(baseline, code("query built from input", 25, false)));
        assertEquals(Baseline.State.NEW, state(baseline, code("another problem", 10, false)));
    }

    @Test
    void aFindingSuppressedInTheBaselineWasAlreadyThere() throws Exception {
        Path file = report(ReportContext.withoutIntel(true), code("query built from input", 10, true));
        Baseline baseline = Baseline.load(file);
        assertEquals(0, baseline.findings());
        assertEquals(Baseline.State.UNCHANGED, state(baseline, code("query built from input", 10, false)));
    }

    @Test
    void theJsonReportNamesThePackageOfADependencyAndNullForCode() throws Exception {
        JsonNode findings = new ObjectMapper().readTree(report(ReportContext.withoutIntel(false),
                dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"),
                code("query built from input", 10, false)).toFile()).get("findings");
        assertEquals("{\"name\":\"org.example:lib\",\"version\":\"1.0\",\"manifest\":\"pom.xml\"}",
                findings.get(0).get("package").toString());
        assertTrue(findings.get(1).get("package").isNull());
    }

    @Test
    void bothReportsSayWhatIsNewSinceTheBaseline() throws Exception {
        Finding old = code("query built from input", 10, false);
        Finding added = code("another problem", 30, false);
        ReportContext context = new ReportContext(false, null, null, baselineOf(old));

        ByteArrayOutputStream text = new ByteArrayOutputStream();
        ReportFormat.named("text").orElseThrow().write(ranked(old, added), context, text);
        String shown = text.toString(StandardCharsets.UTF_8);
        assertTrue(shown.contains("Compared with a baseline of 1 finding: 1 new, 0 disclosed, 0 raised, 0 lowered,"
                + " 1 unchanged, 0 fixed"), shown);
        assertTrue(shown.contains("unchanged  [Semgrep OSS]"), shown);
        assertTrue(shown.contains("new        [Semgrep OSS]"), shown);

        JsonNode json = new ObjectMapper().readTree(report(context, old, added).toFile());
        assertEquals("unchanged", json.get("findings").get(0).get("baseline").asText());
        assertEquals("new", json.get("findings").get(1).get("baseline").asText());
        assertEquals("{\"findings\":1,\"new\":1,\"disclosed\":0,\"raised\":0,\"lowered\":0,\"unchanged\":1,"
                        + "\"fixed\":0,\"changed\":true}",
                json.get("summary").get("baseline").toString());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",
            "not json",
            "[]",
            "{\"findings\":[]}",
            "{\"format\":\"fix-first/2\",\"findings\":[]}",
            "{\"format\":\"fix-first/1\"}",
            "{\"format\":\"fix-first/1\",\"findings\":[]} {}",
            "{\"format\":\"fix-first/1\",\"findings\":[],\"findings\":[]}",
            "{\"format\":\"fix-first/1\",\"findings\":[1]}",
            "{\"format\":\"fix-first/1\",\"findings\":[],\"suppressed\":{}}",
            // A CVE that is not a string.
            "{\"format\":\"fix-first/1\",\"findings\":[{\"ruleId\":\"r\",\"kev\":null,\"priority\":\"high\",\"cves\":[5],"
                    + "\"package\":{\"name\":\"a\",\"version\":\"1\",\"manifest\":\"m\"},"
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            "{\"format\":\"fix-first/1\",\"findings\":[{\"ruleId\":\"r\",\"kev\":null,\"priority\":\"high\",\"cves\":[{}],"
                    + "\"package\":{\"name\":\"a\",\"version\":\"1\",\"manifest\":\"m\"},"
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            // A package without a manifest.
            "{\"format\":\"fix-first/1\",\"findings\":[{\"ruleId\":\"r\",\"kev\":null,\"priority\":\"high\",\"cves\":[],"
                    + "\"package\":{\"name\":\"a\",\"version\":\"1\"},"
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            // Without the priority, or the KEV entry, that raised and lowered are measured against.
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":null,\"kev\":null,"
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":null,\"kev\":null,\"priority\":\"urgent\","
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":null,\"priority\":\"high\","
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":null,\"kev\":5,\"priority\":\"high\","
                    + "\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            // As written before 0.4.0: no fixFirst/v2.
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":null,"
                    + "\"fingerprints\":{\"fixFirst/v1\":\"ab\"}}]}",
            // As written by 0.4.0: a fingerprint, but no package.
            "{\"format\":\"fix-first/1\",\"findings\":[{\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":{},\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}"
    })
    void aBaselineThatCannotBeUsedIsRejected(String content) throws Exception {
        Path file = Files.writeString(dir.resolve("bad.json"), content);
        assertThrows(BaselineLoadException.class, () -> Baseline.load(file));
    }

    @Test
    void theErrorForAnOlderReportSaysToMakeANewBaseline() throws Exception {
        Path file = Files.writeString(dir.resolve("old.json"),
                "{\"format\":\"fix-first/1\",\"findings\":[{\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}");
        BaselineLoadException e = assertThrows(BaselineLoadException.class, () -> Baseline.load(file));
        assertTrue(e.getMessage().contains("0.4.0 and earlier; make a new baseline"), e.getMessage());
    }

    @Test
    void aDependencyWithoutAManifestMatchesOnlyOneWithoutAManifest() throws Exception {
        Finding nowhere = new Finding("Trivy", "CVE-2030-0001", Severity.HIGH, 7.5,
                "Package: org.example:lib\nInstalled Version: 1.0",
                Location.UNKNOWN, Set.of(), Set.of("CVE-2030-0001"), false);
        Baseline baseline = baselineOf(nowhere);
        assertEquals(Baseline.State.UNCHANGED, state(baseline, nowhere));
        assertEquals(Baseline.State.NEW,
                state(baseline, dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml")));
    }

    @Test
    void aDependencyWhoseMessageNamesNoPackageIsComparedByFingerprint() throws Exception {
        Finding unreadable = new Finding("Other", "CVE-2030-0001", Severity.HIGH, 7.5, "lib is vulnerable",
                new Location("pom.xml", 3), Set.of(), Set.of("CVE-2030-0001"), false);
        Path file = report(ReportContext.withoutIntel(false), unreadable);
        assertTrue(new ObjectMapper().readTree(file.toFile()).get("findings").get(0).get("package").isNull());
        Baseline baseline = Baseline.load(file);
        assertEquals(Baseline.State.UNCHANGED, state(baseline, unreadable));
    }

    @Test
    void anEmptyBaselineMakesEverythingNewInEveryFormat() throws Exception {
        ReportContext context = new ReportContext(false, null, null, baselineOf());
        Finding f = code("query built from input", 10, false);

        ByteArrayOutputStream text = new ByteArrayOutputStream();
        ReportFormat.named("text").orElseThrow().write(ranked(f), context, text);
        String shown = text.toString(StandardCharsets.UTF_8);
        assertTrue(shown.contains("Compared with a baseline of 0 findings: 1 new, 0 disclosed, 0 raised, 0 lowered,"
                + " 0 unchanged, 0 fixed"), shown);

        JsonNode json = new ObjectMapper().readTree(report(context, f).toFile());
        assertEquals("{\"findings\":0,\"new\":1,\"disclosed\":0,\"raised\":0,\"lowered\":0,\"unchanged\":0,"
                        + "\"fixed\":0,\"changed\":true}",
                json.get("summary").get("baseline").toString());
        assertEquals("new", json.get("findings").get(0).get("baseline").asText());

        ByteArrayOutputStream sarif = new ByteArrayOutputStream();
        ReportFormat.named("sarif").orElseThrow().write(ranked(f), context, sarif);
        JsonNode run = new ObjectMapper().readTree(sarif.toByteArray()).get("runs").get(0);
        assertEquals(json.get("summary").get("baseline"), run.get("properties").get("summary").get("baseline"));
        assertEquals(1, run.get("results").size());
    }

    @Test
    void onlyNewDisclosedAndRaisedFindingsAreNews() {
        for (Baseline.State state : Baseline.State.values()) {
            boolean expected = state == Baseline.State.NEW || state == Baseline.State.DISCLOSED
                    || state == Baseline.State.RAISED;
            assertEquals(expected, state.isNews(), state + " is news: " + expected);
        }
    }

    /** The report's "changed" for this run's findings compared with the baseline, in JSON and SARIF. */
    private boolean[] changedIn(Baseline baseline, RankedFinding... now) throws Exception {
        ReportContext context = new ReportContext(false, null, null, baseline);
        boolean[] changed = new boolean[2];
        ByteArrayOutputStream json = new ByteArrayOutputStream();
        ReportFormat.named("json").orElseThrow().write(List.of(now), context, json);
        changed[0] = new ObjectMapper().readTree(json.toByteArray()).get("summary").get("baseline")
                .get("changed").asBoolean();
        ByteArrayOutputStream sarif = new ByteArrayOutputStream();
        ReportFormat.named("sarif").orElseThrow().write(List.of(now), context, sarif);
        changed[1] = new ObjectMapper().readTree(sarif.toByteArray()).get("runs").get(0).get("properties")
                .get("summary").get("baseline").get("changed").asBoolean();
        return changed;
    }

    @Test
    void theReportSaysChangedOnlyWhenSomethingIsNewOrMoreUrgent() throws Exception {
        Finding f = code("query built from input", 10, false);
        Baseline baseline = baselineAt(at(f, Severity.MEDIUM, false));
        assertArrayEquals(new boolean[] {false, false}, changedIn(baseline, at(f, Severity.MEDIUM, false)),
                "the same finding at the same priority is not news");
        assertArrayEquals(new boolean[] {false, false}, changedIn(baseline, at(f, Severity.LOW, false)),
                "a lowered finding is not news");
        assertArrayEquals(new boolean[] {false, false}, changedIn(baseline),
                "a fixed finding is not news");
        assertArrayEquals(new boolean[] {true, true}, changedIn(baseline, at(f, Severity.HIGH, false)),
                "a raised finding is news");
        assertArrayEquals(new boolean[] {true, true},
                changedIn(baselineAt(at(f, Severity.CRITICAL, false)), at(f, Severity.CRITICAL, true)),
                "entering KEV is news");
        assertArrayEquals(new boolean[] {true, true},
                changedIn(baseline, at(f, Severity.MEDIUM, false), at(code("another problem", 20, false), Severity.LOW, false)),
                "a new finding is news");
    }

    @Test
    void aSuppressedNewFindingIsNotNews() throws Exception {
        Finding f = code("query built from input", 10, false);
        Baseline baseline = baselineAt(at(f, Severity.MEDIUM, false));
        assertArrayEquals(new boolean[] {false, false},
                changedIn(baseline, at(f, Severity.MEDIUM, false), at(code("another problem", 20, true), Severity.HIGH, false)));
    }

    @Test
    void aNewAdvisoryForADependencyThatWasThereIsNews() throws Exception {
        Baseline baseline = baselineAt(at(
                dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"), Severity.LOW, false));
        assertArrayEquals(new boolean[] {true, true}, changedIn(baseline,
                at(dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"), Severity.LOW, false),
                at(dependency("CVE-2030-0002", "org.example:lib", "1.0", "pom.xml"), Severity.LOW, false)));
    }

    @Test
    void aHigherPriorityIsRaisedAndALowerOneIsLowered() throws Exception {
        Finding f = code("query built from input", 10, false);
        Baseline baseline = baselineAt(at(f, Severity.MEDIUM, false));
        assertEquals(Baseline.State.RAISED, state(baseline, at(f, Severity.HIGH, false)));
        assertEquals(Baseline.State.LOWERED, state(baseline, at(f, Severity.LOW, false)));
        assertEquals(Baseline.State.UNCHANGED, state(baseline, at(f, Severity.MEDIUM, false)));
    }

    @Test
    void enteringKevAtTheSameLevelIsRaisedAndLeavingItIsLowered() throws Exception {
        Finding f = code("query built from input", 10, false);
        assertEquals(Baseline.State.RAISED,
                state(baselineAt(at(f, Severity.CRITICAL, false)), at(f, Severity.CRITICAL, true)));
        Baseline inKev = baselineAt(at(f, Severity.CRITICAL, true));
        assertEquals(Baseline.State.LOWERED, state(inKev, at(f, Severity.CRITICAL, false)));
        assertEquals(Baseline.State.UNCHANGED, state(inKev, at(f, Severity.CRITICAL, true)));
    }

    @Test
    void aDependencyIsComparedWithTheBaselineFindingOfTheSameAdvisory() throws Exception {
        Finding first = dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml");
        Finding second = dependency("CVE-2030-0002", "org.example:lib", "1.0", "pom.xml");
        Baseline baseline = baselineAt(at(first, Severity.HIGH, false), at(second, Severity.LOW, false));

        assertEquals(Baseline.State.RAISED, state(baseline, at(first, Severity.CRITICAL, true)));
        assertEquals(Baseline.State.UNCHANGED, state(baseline, at(second, Severity.LOW, false)));
        assertEquals(Baseline.State.LOWERED, state(baseline, at(second, Severity.INFO, false)));
    }

    @Test
    void aNewAdvisoryIsDisclosedEvenWhenItIsMoreUrgentThanAnythingInTheBaseline() throws Exception {
        Baseline baseline = baselineAt(at(
                dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml"), Severity.LOW, false));
        assertEquals(Baseline.State.DISCLOSED, state(baseline, at(
                dependency("CVE-2030-0002", "org.example:lib", "1.0", "pom.xml"), Severity.CRITICAL, true)));
    }

    @Test
    void aFindingThatIsNoLongerReportedIsFixed() throws Exception {
        Finding kept = code("query built from input", 10, false);
        Finding gone = code("another problem", 20, false);
        Finding dependency = dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml");
        Finding otherDependency = dependency("CVE-2030-0001", "org.example:other", "1.0", "pom.xml");
        Baseline baseline = baselineOf(kept, gone, dependency, otherDependency);

        assertEquals(0, fixed(baseline, kept, gone, dependency, otherDependency));
        assertEquals(2, fixed(baseline, code("query built from input", 40, false), dependency));
        assertEquals(4, fixed(baseline));
    }

    @Test
    void aDependencyFindingThatLostOneOfTwoCvesIsNotFixed() throws Exception {
        Finding both = new Finding("Trivy", "CVE-2030-0001", Severity.HIGH, 7.5,
                "Package: org.example:lib\nInstalled Version: 1.0", new Location("pom.xml", 3), Set.of(),
                Set.of("CVE-2030-0001", "CVE-2030-0002"), false);
        Baseline baseline = baselineOf(both);
        assertEquals(0, fixed(baseline, dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml")));
        assertEquals(1, fixed(baseline, dependency("CVE-2030-0003", "org.example:lib", "1.0", "pom.xml")));
    }

    @Test
    void aScannerThatReportsNothingAtAllIsSilentButOneWithFewerFindingsIsNot() throws Exception {
        Finding sql = code("query built from input", 10, false);
        Finding other = code("another problem", 20, false);
        Finding lib = dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml");
        Baseline baseline = baselineOf(sql, other, lib);

        assertEquals(Map.of(), baseline.silentScanners(ranked(sql, other, lib)));
        assertEquals(Map.of(), baseline.silentScanners(ranked(sql, lib)));
        assertEquals(Map.of("Trivy", 1), baseline.silentScanners(ranked(sql, other)));
        assertEquals(Map.of("Semgrep OSS", 2, "Trivy", 1), baseline.silentScanners(List.of()));
    }

    @Test
    void aScannerWhoseOnlyFindingsAreSuppressedNowIsNotSilent() throws Exception {
        Finding sql = code("query built from input", 10, false);
        assertEquals(Map.of(), baselineOf(sql).silentScanners(ranked(code("query built from input", 10, true))));
    }

    @Test
    void aFindingThatTheScannerSuppressesNowIsHiddenNotFixed() throws Exception {
        Baseline baseline = baselineOf(code("query built from input", 10, false));
        assertEquals(0, fixed(baseline, code("query built from input", 10, true)));
    }

    @Test
    void aFindingSuppressedInTheBaselineIsNotCountedAsFixed() throws Exception {
        Path file = report(ReportContext.withoutIntel(true), code("query built from input", 10, true));
        assertEquals(0, fixed(Baseline.load(file)));
    }

    @Test
    void aMissingOrOversizedBaselineIsRejected() throws Exception {
        assertThrows(BaselineLoadException.class, () -> Baseline.load(dir.resolve("absent.json")));
        Path file = report(ReportContext.withoutIntel(false));
        assertThrows(BaselineLoadException.class, () -> Baseline.load(file, 10));
    }
}
