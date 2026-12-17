package io.github.ronkatz72.fixfirst.baseline;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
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
import java.util.List;
import java.util.Set;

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

    private Path report(ReportContext context, Finding... findings) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ReportFormat.named("json").orElseThrow().write(ranked(findings), context, out);
        return Files.write(dir.resolve("baseline.json"), out.toByteArray());
    }

    private Baseline baselineOf(Finding... findings) throws Exception {
        return Baseline.load(report(ReportContext.withoutIntel(false), findings));
    }

    private static Baseline.State state(Baseline baseline, Finding f) {
        return baseline.stateOf(f, Fingerprint.v2(List.of(f)).get(f));
    }

    @Test
    void aDependencyThatWasAlreadyThereIsUnchanged() throws Exception {
        Finding f = dependency("CVE-2030-0001", "org.example:lib", "1.0", "pom.xml");
        assertEquals(Baseline.State.UNCHANGED, state(baselineOf(f), f));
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
        assertTrue(shown.contains("Compared with a baseline of 1 finding: 1 new, 0 disclosed, 1 unchanged"), shown);
        assertTrue(shown.contains("unchanged  [Semgrep OSS]"), shown);
        assertTrue(shown.contains("new        [Semgrep OSS]"), shown);

        JsonNode json = new ObjectMapper().readTree(report(context, old, added).toFile());
        assertEquals("unchanged", json.get("findings").get(0).get("baseline").asText());
        assertEquals("new", json.get("findings").get(1).get("baseline").asText());
        assertEquals("{\"findings\":1,\"new\":1,\"disclosed\":0,\"unchanged\":1}",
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
            // As written by 0.4.0: a fingerprint, but no package.
            "{\"format\":\"fix-first/1\",\"findings\":[{\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}",
            "{\"format\":\"fix-first/1\",\"findings\":[{\"package\":{},\"fingerprints\":{\"fixFirst/v2\":\"ab\"}}]}"
    })
    void aBaselineThatCannotBeUsedIsRejected(String content) throws Exception {
        Path file = Files.writeString(dir.resolve("bad.json"), content);
        assertThrows(BaselineLoadException.class, () -> Baseline.load(file));
    }

    @Test
    void aMissingOrOversizedBaselineIsRejected() throws Exception {
        assertThrows(BaselineLoadException.class, () -> Baseline.load(dir.resolve("absent.json")));
        Path file = report(ReportContext.withoutIntel(false));
        assertThrows(BaselineLoadException.class, () -> Baseline.load(file, 10));
    }
}
