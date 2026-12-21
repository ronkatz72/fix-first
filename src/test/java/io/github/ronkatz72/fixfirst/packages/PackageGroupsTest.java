package io.github.ronkatz72.fixfirst.packages;

import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PackageGroupsTest {

    private static RankedFinding trivy(String pkg, String version, String cve, Severity severity, String manifest) {
        Finding f = new Finding("Trivy", cve, severity, null,
                "Package: " + pkg + "\nInstalled Version: " + version,
                new Location(manifest, 0), Set.of(), Set.of(cve), false);
        return new RankedFinding(f, severity, null, null, null, null, List.of());
    }

    private static RankedFinding grype(String artifact, String version, String cve, Severity severity) {
        Finding f = new Finding("Grype", cve, severity, null,
                "A " + severity + " vulnerability in java-archive package: " + artifact + ", version " + version
                        + " was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of(cve), false);
        return new RankedFinding(f, severity, null, null, null, null, List.of());
    }

    private static RankedFinding exploited(RankedFinding r, double epss) {
        return new RankedFinding(r.finding(), Severity.CRITICAL,
                new KevCatalog.Entry(r.finding().ruleId(), LocalDate.of(2024, 1, 1), LocalDate.of(2024, 1, 22), false),
                r.finding().ruleId(), epss, 0.9, List.of("in CISA KEV"));
    }

    @Test
    void groupsFindingsOfOnePackageAndVersionAcrossManifests() {
        List<PackageGroups.Group> groups = PackageGroups.of(List.of(
                trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "a/pom.xml"),
                trivy("org.example:lib", "1.0", "CVE-2024-0002", Severity.MEDIUM, "b/pom.xml")));

        assertEquals(1, groups.size());
        PackageGroups.Group g = groups.get(0);
        assertEquals("maven", g.ecosystem());
        assertEquals(2, g.findings().size());
        assertEquals(2, g.vulnerabilities());
        assertEquals(Severity.HIGH, g.priority());
        assertEquals(List.of("a/pom.xml", "b/pom.xml"), List.copyOf(g.manifests()));
    }

    @Test
    void keepsDifferentVersionsAndDifferentMavenGroupsApart() {
        List<PackageGroups.Group> groups = PackageGroups.of(List.of(
                trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml"),
                trivy("org.example:lib", "2.0", "CVE-2024-0002", Severity.HIGH, "pom.xml"),
                trivy("com.other:lib", "1.0", "CVE-2024-0003", Severity.HIGH, "pom.xml")));

        assertEquals(3, groups.size());
    }

    @Test
    void anArtifactOnlyNameJoinsTheOneGroupWithTheSameArtifactAndVersion() {
        List<PackageGroups.Group> groups = PackageGroups.of(List.of(
                trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml"),
                grype("lib", "1.0", "CVE-2024-0002", Severity.HIGH)));

        assertEquals(1, groups.size());
        assertEquals("org.example:lib", groups.get(0).name());
        assertEquals(Set.of("Trivy", "Grype"), groups.get(0).scanners());
    }

    @Test
    void anArtifactOnlyNameStaysAloneWhenTwoGroupsCouldTakeIt() {
        List<PackageGroups.Group> groups = PackageGroups.of(List.of(
                trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml"),
                trivy("com.other:lib", "1.0", "CVE-2024-0002", Severity.HIGH, "pom.xml"),
                grype("lib", "1.0", "CVE-2024-0003", Severity.HIGH)));

        assertEquals(3, groups.size(), "guessing which lib Grype meant would hide the other one");
    }

    @Test
    void doesNotMergeAnUnknownEcosystemWithAKnownOne() {
        RankedFinding unknown = trivy("lib", "1.0", "CVE-2024-0001", Severity.HIGH, "vendor/deps.lock");
        RankedFinding npm = trivy("lib", "1.0", "CVE-2024-0002", Severity.HIGH, "package-lock.json");

        List<PackageGroups.Group> groups = PackageGroups.of(List.of(unknown, npm));

        assertEquals(2, groups.size());
        assertEquals(2, groups.stream().map(PackageGroups.Group::ecosystem).distinct().count());
        assertTrue(groups.stream().anyMatch(g -> g.ecosystem() == null));
    }

    @Test
    void ordersByPriorityThenKnownExploitedThenFindingCountThenName() {
        RankedFinding critical = exploited(trivy("org.example:a", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml"), 0.9);
        List<RankedFinding> input = List.of(
                trivy("org.example:d", "1.0", "CVE-2024-0010", Severity.HIGH, "pom.xml"),
                trivy("org.example:c", "1.0", "CVE-2024-0011", Severity.HIGH, "pom.xml"),
                trivy("org.example:c", "1.0", "CVE-2024-0012", Severity.HIGH, "pom.xml"),
                trivy("org.example:b", "1.0", "CVE-2024-0013", Severity.HIGH, "pom.xml"),
                trivy("org.example:z", "1.0", "CVE-2024-0014", Severity.LOW, "pom.xml"),
                critical);

        List<String> names = PackageGroups.of(input).stream().map(PackageGroups.Group::name).toList();

        assertEquals(List.of("org.example:a", "org.example:c", "org.example:b", "org.example:d", "org.example:z"), names);
    }

    @Test
    void countsKnownExploitedCvesOnceAndKeepsAMissingEpssMissing() {
        RankedFinding one = exploited(trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml"), 0.2);
        RankedFinding sameCveElsewhere = exploited(trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "other/pom.xml"), 0.7);
        RankedFinding noScore = trivy("org.example:other", "1.0", "CVE-2024-0002", Severity.HIGH, "pom.xml");

        List<PackageGroups.Group> groups = PackageGroups.of(List.of(one, sameCveElsewhere, noScore));

        PackageGroups.Group lib = groups.get(0);
        assertEquals(1, lib.knownExploited());
        assertEquals(0.7, lib.maxEpss().getAsDouble());
        assertTrue(groups.get(1).maxEpss().isEmpty(), "no EPSS score is not a score of zero");
    }

    @Test
    void leavesCodeFindingsOut() {
        Finding code = new Finding("Semgrep OSS", "sqli", Severity.HIGH, null, "SQL injection",
                new Location("src/Login.java", 42), Set.of("CWE-89"), Set.of(), false);

        assertTrue(PackageGroups.of(List.of(new RankedFinding(code, Severity.HIGH, null, null, null, null, List.of()))).isEmpty());
    }

    @Test
    void normalizesManifestPathsOfDifferentScanners() {
        Finding osv = new Finding("osv-scanner", "CVE-2024-0001", Severity.HIGH, null,
                "Package 'org.example:lib@1.0' is vulnerable to CVE-2024-0001",
                new Location("file:///builds/example/pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);
        RankedFinding trivy = trivy("org.example:lib", "1.0", "CVE-2024-0002", Severity.HIGH, "./pom.xml");

        PackageGroups.Group g = PackageGroups.of(List.of(
                new RankedFinding(osv, Severity.HIGH, null, null, null, null, List.of()), trivy)).get(0);

        assertEquals(List.of("builds/example/pom.xml", "pom.xml"), List.copyOf(g.manifests()));
    }
}
