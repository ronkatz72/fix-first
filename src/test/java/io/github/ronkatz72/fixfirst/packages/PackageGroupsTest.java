package io.github.ronkatz72.fixfirst.packages;

import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import io.github.ronkatz72.fixfirst.dedupe.Duplicates;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;

import java.nio.file.Path;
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

    private static RankedFinding trivyFixed(String pkg, String cve, String fixed) {
        Finding f = new Finding("Trivy", cve, Severity.HIGH, null,
                "Package: " + pkg + "\nInstalled Version: 1.0\nVulnerability " + cve + "\nFixed Version: " + fixed,
                new Location("pom.xml", 0), Set.of(), Set.of(cve), false);
        return new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of());
    }

    @Test
    void listsTheFixedVersionsEachScannerReportedSideBySide() {
        Finding grype = new Finding("grype", "CVE-2024-0001-lib", Severity.HIGH, null,
                "A high vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false, null,
                "Version 1.0 is affected with an available fix in versions 1.1");

        PackageGroups.Group g = PackageGroups.of(List.of(
                trivyFixed("org.example:lib", "CVE-2024-0001", "1.2"),
                new RankedFinding(grype, Severity.HIGH, null, null, null, null, List.of()))).get(0);

        assertEquals(2, g.fixes().size());
        assertEquals("Trivy", g.fixes().get(0).scanner());
        assertEquals(List.of("1.2"), List.copyOf(g.fixes().get(0).versions()));
        assertEquals("grype", g.fixes().get(1).scanner());
        assertEquals(List.of("1.1"), List.copyOf(g.fixes().get(1).versions()), "different versions stay different");
    }

    @Test
    void collectsTheVersionsOfAllFindingsAndCountsThoseWithoutOne() {
        PackageGroups.Group g = PackageGroups.of(List.of(
                trivyFixed("org.example:lib", "CVE-2024-0001", "1.2"),
                trivyFixed("org.example:lib", "CVE-2024-0002", "1.10"),
                trivyFixed("org.example:lib", "CVE-2024-0003", ""))).get(0);

        PackageGroups.ScannerFix fix = g.fixes().get(0);
        assertEquals(List.of("1.2", "1.10"), List.copyOf(fix.versions()));
        assertEquals(2, fix.withFix());
        assertEquals(1, fix.noFixReported());
        assertEquals(0, fix.noInformation());
    }

    @Test
    void aScannerThatNamesNoFixIsLeftOutInsteadOfCountingAsNoFix() {
        PackageGroups.Group g = PackageGroups.of(List.of(
                trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml"))).get(0);

        assertTrue(g.fixes().isEmpty(), "a Trivy message without a Fixed Version line says nothing");
    }

    @Test
    void readsTheFixedVersionsOfTrivyAndGrypeFromTheirOwnOutput() throws Exception {
        List<Finding> findings = new java.util.ArrayList<>();
        for (String name : List.of("trivy.sarif", "grype.sarif")) {
            findings.addAll(new SarifParser().parse(Path.of(
                    PackageGroupsTest.class.getResource("/sarif/" + name).toURI())));
        }

        List<PackageGroups.Group> groups = PackageGroups.of(
                Duplicates.merge(Prioritizer.withoutIntel().rank(findings)));

        PackageGroups.Group log4j = groups.stream()
                .filter(g -> g.name().equals("org.apache.logging.log4j:log4j-core")).findFirst().orElseThrow();
        assertEquals("2.14.1", log4j.version());
        assertEquals(2, log4j.fixes().size(), "Trivy and Grype both said so");
        assertEquals(List.of("2.15.0"), List.copyOf(log4j.fixes().get(0).versions()));
        assertEquals(List.of("2.15.0"), List.copyOf(log4j.fixes().get(1).versions()));
    }

    @Test
    void namesAMergedPackageByTheReportWithAMavenGroupWhicheverScannerIsShown() {
        Finding shown = grype("lib", "1.0", "CVE-2024-0001", Severity.HIGH).finding();
        Finding other = trivy("org.example:lib", "1.0", "CVE-2024-0001", Severity.HIGH, "pom.xml").finding();
        RankedFinding merged = new RankedFinding(shown, Severity.HIGH, null, null, null, null, List.of(), List.of(other));

        List<PackageGroups.Group> groups = PackageGroups.of(List.of(merged,
                trivy("org.example:lib", "1.0", "CVE-2024-0002", Severity.HIGH, "pom.xml")));

        assertEquals(1, groups.size());
        assertEquals("org.example:lib", groups.get(0).name());
        assertEquals("maven", groups.get(0).ecosystem());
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

    // The vulnerabilities and the known exploited ones of a group, with aliases and every CVE.

    private static final String LOG4SHELL = "CVE-2021-44228";
    private static final String SPRING4SHELL = "CVE-2022-22965";

    private static KevCatalog kev() throws Exception {
        return KevCatalog.load(Path.of(PackageGroupsTest.class.getResource("/intel/kev.json").toURI()));
    }

    /** What OSV-Scanner reports: a CVE, with the GHSA id of the same advisory as an alias. */
    private static RankedFinding osvWithAlias(String cve, String alias) {
        Finding f = new Finding("osv-scanner", cve, Severity.HIGH, null,
                "Package 'org.example:lib@1.0' is vulnerable to '" + cve + "' (also known as '" + alias + "').",
                new Location("/w/pom.xml", 0), Set.of(), Set.of(cve), false, null, null, Set.of(alias));
        return new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of());
    }

    /** What Grype reports without --by-cve: a GHSA id and no CVE. */
    private static RankedFinding grypeGhsa(String ghsa) {
        Finding f = new Finding("Grype", "GHSA-" + ghsa.substring(5).toLowerCase() + "-lib", Severity.HIGH, null,
                "A HIGH vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of(), false, null, null, Set.of(ghsa));
        return new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of());
    }

    private static RankedFinding withCves(String name, Set<String> cves, Set<String> aliases) {
        Finding f = new Finding("Trivy", cves.iterator().next(), Severity.HIGH, null,
                "Package: " + name + "\nInstalled Version: 1.0", new Location("pom.xml", 0), Set.of(), cves, false,
                null, null, aliases);
        return new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of());
    }

    @Test
    void countsAVulnerabilityOnceWhenOneScannerGivesACveAndAnotherAGhsaId() {
        PackageGroups.Group g = PackageGroups.of(List.of(
                osvWithAlias(LOG4SHELL, "GHSA-JFH8-C2JP-5V3Q"), grypeGhsa("GHSA-JFH8-C2JP-5V3Q"))).get(0);

        assertEquals(2, g.findings().size());
        assertEquals(1, g.vulnerabilities());
    }

    @Test
    void keepsTwoVulnerabilitiesApartWhenTheirIdsDifferFromEachOther() {
        PackageGroups.Group g = PackageGroups.of(List.of(
                osvWithAlias(LOG4SHELL, "GHSA-JFH8-C2JP-5V3Q"), grypeGhsa("GHSA-599F-7C49-W659"))).get(0);

        assertEquals(2, g.vulnerabilities());
    }

    @Test
    void countsAKnownExploitedVulnerabilityOnceWhateverIdsTheScannersGiveIt() throws Exception {
        PackageGroups.Group g = PackageGroups.of(List.of(
                osvWithAlias(LOG4SHELL, "GHSA-JFH8-C2JP-5V3Q"), grypeGhsa("GHSA-JFH8-C2JP-5V3Q")), kev()).get(0);

        assertEquals(1, g.vulnerabilities());
        assertEquals(1, g.knownExploited());
    }

    @Test
    void countsEveryCveOfAFindingThatIsInTheCatalogNotOnlyTheOneThatRankedIt() throws Exception {
        RankedFinding both = withCves("org.example:lib", Set.of(LOG4SHELL, SPRING4SHELL), Set.of());

        PackageGroups.Group g = PackageGroups.of(List.of(both), kev()).get(0);

        assertEquals(1, g.findings().size());
        assertEquals(2, g.vulnerabilities());
        assertEquals(2, g.knownExploited());
    }

    @Test
    void readsTheCvesOfEveryReportOfAMergedFinding() throws Exception {
        Finding shown = trivy("org.example:lib", "1.0", LOG4SHELL, Severity.HIGH, "pom.xml").finding();
        Finding other = withCves("org.example:lib", Set.of(LOG4SHELL, SPRING4SHELL), Set.of()).finding();
        RankedFinding merged = new RankedFinding(shown, Severity.HIGH, null, null, null, null, List.of(), List.of(other));

        PackageGroups.Group g = PackageGroups.of(List.of(merged), kev()).get(0);

        assertEquals(2, g.vulnerabilities());
        assertEquals(2, g.knownExploited());
    }

    @Test
    void doesNotAttachTheAliasesOfAFindingWithSeveralCvesToOneOfThem() {
        // The GHSA id could belong to either CVE, so it is not used: the count may be too high,
        // but one vulnerability does not disappear into another.
        RankedFinding two = withCves("org.example:lib", Set.of(LOG4SHELL, SPRING4SHELL), Set.of("GHSA-JFH8-C2JP-5V3Q"));

        PackageGroups.Group g = PackageGroups.of(List.of(two, grypeGhsa("GHSA-JFH8-C2JP-5V3Q"))).get(0);

        assertEquals(3, g.vulnerabilities());
    }

    @Test
    void countsTheCveThatRankedAFindingWhenThereIsNoCatalog() {
        PackageGroups.Group g = PackageGroups.of(List.of(
                exploited(trivy("org.example:lib", "1.0", LOG4SHELL, Severity.HIGH, "pom.xml"), 0.9))).get(0);

        assertEquals(1, g.knownExploited());
    }

    /** A finding with two CVEs that the ranking found in KEV by the first of them. */
    private static RankedFinding twoCvesRankedByKev(String rankedCve) {
        RankedFinding two = withCves("org.example:lib", Set.of(LOG4SHELL, SPRING4SHELL), Set.of());
        return new RankedFinding(two.finding(), Severity.CRITICAL,
                new KevCatalog.Entry(rankedCve, LocalDate.of(2021, 12, 10), LocalDate.of(2021, 12, 24), true),
                rankedCve, 0.9, 0.99, List.of("in CISA KEV"));
    }

    @Test
    void countsAMultiCveKevFindingTogetherWithAnOsvAndGrypeAliasPair() throws Exception {
        List<RankedFinding> findings = List.of(twoCvesRankedByKev(LOG4SHELL),
                osvWithAlias(LOG4SHELL, "GHSA-JFH8-C2JP-5V3Q"), grypeGhsa("GHSA-JFH8-C2JP-5V3Q"));

        PackageGroups.Group withCatalog = PackageGroups.of(findings, kev()).get(0);
        PackageGroups.Group withoutCatalog = PackageGroups.of(findings).get(0);

        // Log4Shell with its GHSA id, and Spring4Shell.
        assertEquals(2, withCatalog.vulnerabilities());
        assertEquals(2, withCatalog.knownExploited());
        assertEquals(2, withoutCatalog.vulnerabilities());
        assertEquals(1, withoutCatalog.knownExploited(), "only the one that ranked the finding");
    }

    @Test
    void comparesTheCveThatRankedAFindingInUpperCaseLikeEveryOtherId() {
        PackageGroups.Group g = PackageGroups.of(List.of(twoCvesRankedByKev(LOG4SHELL.toLowerCase()))).get(0);

        assertEquals(2, g.vulnerabilities(), "the lower case id is not a third vulnerability");
        assertEquals(1, g.knownExploited());
    }
}
