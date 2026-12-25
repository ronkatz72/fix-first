package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DuplicatesTest {

    private static final String CVE = "CVE-2021-39144";

    private static Finding trivy(String pkg, String version, String uri, int line, double score) {
        return new Finding("Trivy", CVE, Severity.fromScore(score), score,
                "Package: " + pkg + "\nInstalled Version: " + version + "\nVulnerability " + CVE,
                new Location(uri, line), Set.of(), Set.of(CVE), false);
    }

    private static Finding osv(String pkg, String version, String uri, double score) {
        return new Finding("osv-scanner", CVE, Severity.fromScore(score), score,
                "Package '" + pkg + "@" + version + "' is vulnerable to '" + CVE + "'.",
                new Location(uri, 0), Set.of(), Set.of(CVE), false);
    }

    private static Finding code(String tool, String uri, int line, String cwe) {
        return new Finding(tool, "sql-injection", Severity.HIGH, null, "SQL injection",
                new Location(uri, line), Set.of(cwe), Set.of(), false);
    }

    private static Finding secret(String tool, String uri, int line) {
        return new Finding(tool, "aws-access-key", Severity.CRITICAL, null, "secret found",
                new Location(uri, line), Set.of(), Set.of(), false);
    }

    private static List<RankedFinding> merge(Finding... findings) {
        return Duplicates.merge(Prioritizer.withoutIntel().rank(List.of(findings)));
    }

    @Test
    void mergesTheSameDependencyVulnerabilityFromTwoScanners() {
        List<RankedFinding> merged = merge(
                trivy("com.thoughtworks.xstream:xstream", "1.4.5", "pom.xml", 333, 8.6),
                osv("com.thoughtworks.xstream:xstream", "1.4.5", "/home/runner/work/app/app/pom.xml", 8.5));

        assertEquals(1, merged.size());
        RankedFinding r = merged.get(0);
        assertEquals(List.of("Trivy", "osv-scanner"), r.tools());
        // The higher score wins, and the location with a line number is shown.
        assertEquals(8.6, r.finding().securitySeverity());
        assertEquals(new Location("pom.xml", 333), r.finding().location());
    }

    @Test
    void showsTheLineEvenWhenTheFindingWithoutOneRanksFirst() {
        List<RankedFinding> merged = merge(
                trivy("org.example:lib", "1.0", "pom.xml", 12, 7.0),
                osv("org.example:lib", "1.0", "/src/app/pom.xml", 9.0));

        assertEquals(1, merged.size());
        assertEquals("osv-scanner", merged.get(0).finding().tool());
        assertEquals(new Location("pom.xml", 12), merged.get(0).finding().location());
        assertEquals(Severity.CRITICAL, merged.get(0).priority());
    }

    @Test
    void onATieShowsTheReportWithALine() {
        // Same severity and score: the report with the precise location is shown, with its own
        // message, whichever came first.
        List<RankedFinding> merged = merge(
                osv("org.example:lib", "1.0", "/a/pom.xml", 9.8),
                trivy("org.example:lib", "1.0", "pom.xml", 7, 9.8));

        assertEquals(1, merged.size());
        assertEquals("Trivy", merged.get(0).finding().tool());
        assertEquals(new Location("pom.xml", 7), merged.get(0).finding().location());
        assertEquals(List.of("Trivy", "osv-scanner"), merged.get(0).tools());
    }

    @Test
    void mergesGrypeWhichGivesJavaPackagesWithoutTheirGroup() {
        Finding grype = new Finding("grype", CVE + "-xstream", Severity.HIGH, 8.5,
                "A high vulnerability in java-archive package: xstream, version 1.4.5 was found at: /pom.xml",
                new Location("/pom.xml", 1), Set.of(), Set.of(CVE), false);
        List<RankedFinding> merged = merge(
                trivy("com.thoughtworks.xstream:xstream", "1.4.5", "pom.xml", 333, 8.6), grype);

        assertEquals(1, merged.size());
        assertEquals(List.of("Trivy", "grype"), merged.get(0).tools());
    }

    @Test
    void prefersTheDeclaredLineOverGrypesPlaceholderLine() {
        // Grype writes line 1 for every dependency; Trivy the line that declares it.
        Finding grype = new Finding("grype", CVE + "-xstream", Severity.CRITICAL, 9.8,
                "A critical vulnerability in java-archive package: xstream, version 1.4.5 was found at: /pom.xml",
                new Location("/pom.xml", 1), Set.of(), Set.of(CVE), false);
        List<RankedFinding> merged = merge(grype,
                trivy("com.thoughtworks.xstream:xstream", "1.4.5", "pom.xml", 333, 9.8),
                osv("com.thoughtworks.xstream:xstream", "1.4.5", "/w/pom.xml", 9.8));

        assertEquals(1, merged.size());
        assertEquals("Trivy", merged.get(0).finding().tool());
        assertEquals(new Location("pom.xml", 333), merged.get(0).finding().location());
        assertEquals(3, merged.get(0).tools().size());
    }

    @Test
    void mergesCheckmarxOneSca() {
        String cve = "CVE-2022-22965";
        Finding checkmarx = new Finding("Checkmarx One", cve + " (sca)", Severity.CRITICAL, 9.0,
                "Maven-org.springframework:spring-beans-5.3.17 (" + cve + ")",
                new Location("pom.xml", 1), Set.of(), Set.of(cve), false);
        Finding trivy = new Finding("Trivy", cve, Severity.CRITICAL, 9.8,
                "Package: org.springframework:spring-beans\nInstalled Version: 5.3.17\nVulnerability " + cve,
                new Location("pom.xml", 41), Set.of(), Set.of(cve), false);

        List<RankedFinding> merged = merge(checkmarx, trivy);
        assertEquals(1, merged.size());
        assertEquals(List.of("Trivy", "Checkmarx One"), merged.get(0).tools());
    }

    @Test
    void keepsTheSameCveInDifferentPackagesApart() {
        // Jackson 2 and Jackson 3 both affected: two upgrades to make, so two findings.
        List<RankedFinding> merged = merge(
                trivy("com.fasterxml.jackson.core:jackson-databind", "2.21.5", "pom.xml", 269, 7.5),
                osv("tools.jackson.core:jackson-databind", "3.1.5", "/src/pom.xml", 7.5));

        assertEquals(2, merged.size());
        assertTrue(merged.stream().allMatch(r -> r.duplicates().isEmpty()));
    }

    @Test
    void keepsDifferentVersionsApart() {
        assertEquals(2, merge(
                trivy("org.example:lib", "1.0", "pom.xml", 1, 7.0),
                osv("org.example:lib", "1.1", "/src/pom.xml", 7.0)).size());
    }

    @Test
    void keepsDifferentManifestsApart() {
        assertEquals(2, merge(
                trivy("org.example:lib", "1.0", "service-a/pom.xml", 1, 7.0),
                osv("org.example:lib", "1.0", "/src/service-b/pom.xml", 7.0)).size());
    }

    @Test
    void neverMergesTwoFindingsFromTheSameTool() {
        assertEquals(2, merge(
                trivy("org.example:lib", "1.0", "pom.xml", 1, 7.0),
                trivy("org.example:lib", "1.0", "pom.xml", 2, 7.0)).size());
    }

    @Test
    void leavesDependencyFindingsWithAnUnknownMessageFormatAlone() {
        Finding other = new Finding("Grype", CVE, Severity.HIGH, 8.6, "xstream 1.4.5 is vulnerable",
                new Location("pom.xml", 0), Set.of(), Set.of(CVE), false);
        assertEquals(2, merge(trivy("com.thoughtworks.xstream:xstream", "1.4.5", "pom.xml", 333, 8.6),
                other).size());
    }

    @Test
    void mergesCodeFindingsOnTheSameLineWithTheSameCwe() {
        List<RankedFinding> merged = merge(
                code("Semgrep OSS", "src/Login.java", 42, "CWE-89"),
                code("CodeQL", "./src/Login.java", 42, "CWE-89"));

        assertEquals(1, merged.size());
        assertEquals(List.of("CodeQL", "Semgrep OSS"), merged.get(0).tools());
    }

    @Test
    void keepsCodeFindingsWithDifferentCwesOrLinesApart() {
        assertEquals(2, merge(
                code("Semgrep OSS", "src/Login.java", 42, "CWE-89"),
                code("CodeQL", "src/Login.java", 42, "CWE-79")).size());
        assertEquals(2, merge(
                code("Semgrep OSS", "src/Login.java", 42, "CWE-89"),
                code("CodeQL", "src/Login.java", 43, "CWE-89")).size());
    }

    @Test
    void mergesSecretsOnTheSameLine() {
        List<RankedFinding> merged = merge(
                secret("gitleaks", "config/app.env", 3),
                secret("trufflehog", "config\\app.env", 3));
        assertEquals(1, merged.size());
        assertEquals(2, merged.get(0).tools().size());
    }

    @Test
    void neverMergesASecretWithACodeFinding() {
        assertEquals(2, merge(
                secret("gitleaks", "src/Login.java", 42),
                code("Semgrep OSS", "src/Login.java", 42, "CWE-798")).size());
    }

    @Test
    void leavesSuppressedFindingsAlone() {
        Finding suppressed = new Finding("CodeQL", "sql-injection", Severity.HIGH, null, "SQL injection",
                new Location("src/Login.java", 42), Set.of("CWE-89"), Set.of(), true);
        assertEquals(2, merge(code("Semgrep OSS", "src/Login.java", 42, "CWE-89"), suppressed).size());
    }

    @Test
    void mergesThreeToolsIntoOneFinding() {
        Finding grype = new Finding("Grype", CVE, Severity.HIGH, 8.5,
                "Package 'com.thoughtworks.xstream:xstream@1.4.5' is vulnerable to '" + CVE + "'.",
                new Location("pom.xml", 0), Set.of(), Set.of(CVE), false);
        List<RankedFinding> merged = merge(
                trivy("com.thoughtworks.xstream:xstream", "1.4.5", "pom.xml", 333, 8.6),
                osv("com.thoughtworks.xstream:xstream", "1.4.5", "/w/pom.xml", 8.5),
                grype);
        assertEquals(1, merged.size());
        assertEquals(2, merged.get(0).duplicates().size());
    }

    @Test
    void keepsTheRankOrder() {
        List<RankedFinding> merged = merge(
                code("Semgrep OSS", "src/A.java", 1, "CWE-89"),
                trivy("org.example:lib", "1.0", "pom.xml", 1, 9.8),
                osv("org.example:lib", "1.0", "/w/pom.xml", 9.8));
        assertEquals(2, merged.size());
        assertEquals(Severity.CRITICAL, merged.get(0).priority());
        assertEquals(Severity.HIGH, merged.get(1).priority());
    }

    @ParameterizedTest
    @CsvSource({
            "pom.xml,                         pom.xml,                   true",
            "pom.xml,                         /home/runner/app/pom.xml,  true",
            "./app/pom.xml,                   /work/app/pom.xml,         true",
            "app\\pom.xml,                    app/pom.xml,               true",
            "a/pom.xml,                       b/pom.xml,                 false",
            "/pom.xml,                        /builds/app/pom.xml,       true",
            "/pom.xml,                        pom.xml,                   true",
            "mypom.xml,                       pom.xml,                   false",
            "'',                              pom.xml,                   false",
            "file:///builds/app/pom.xml,      pom.xml,                   true",
            "file:///builds/app/pom.xml,      /home/runner/app/pom.xml,  false",
            "file:///builds/app/pom.xml,      app/pom.xml,               true",
            "//server-a/share/pom.xml,        //server-b/share/pom.xml,  false",
            "//server-a/share/pom.xml,        //server-a/share/pom.xml,  true"
    })
    void matchesPathsReportedFromDifferentRoots(String a, String b, boolean same) {
        assertEquals(same, Duplicates.samePath(a, b));
        assertEquals(same, Duplicates.samePath(b, a));
    }

    @Test
    void mergesTheSameVulnerabilityOfOsvScannerAndTrivyWhateverTheyCallThePomFile() {
        List<RankedFinding> merged = merge(
                trivy("org.example:lib", "1.0", "pom.xml", 0, 8.0),
                osv("org.example:lib", "1.0", "file:///builds/example/pom.xml", 8.0));

        assertEquals(1, merged.size());
        assertEquals(2, merged.get(0).tools().size());
    }

    @Test
    void singleReportsAreReturnedUnchanged() {
        RankedFinding only = Prioritizer.withoutIntel().rank(List.of(code("Semgrep OSS", "A.java", 1, "CWE-89"))).get(0);
        List<RankedFinding> merged = Duplicates.merge(List.of(only));
        assertEquals(List.of(only), merged);
        assertFalse(merged.get(0).tools().isEmpty());
    }

    private static Finding osvWithAlias(Set<String> cves, String alias) {
        return new Finding("osv-scanner", cves.iterator().next(), Severity.HIGH, null,
                "Package 'org.example:lib@1.0' is vulnerable to '" + cves.iterator().next() + "' (also known as '" + alias + "').",
                new Location("/w/pom.xml", 0), Set.of(), cves, false, null, null, Set.of(alias));
    }

    /** Grype without --by-cve: the advisory is a GHSA id and there is no CVE. */
    private static Finding grypeGhsa(String ghsa) {
        return new Finding("Grype", "GHSA-" + ghsa.substring(5).toLowerCase() + "-lib", Severity.HIGH, null,
                "A HIGH vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of(), false, null, null, Set.of(ghsa));
    }

    @Test
    void mergesAGhsaOnlyReportWithTheCveReportThatNamesTheSameGhsaAsAnAlias() {
        List<RankedFinding> merged = merge(
                osvWithAlias(Set.of("CVE-2021-44228"), "GHSA-JFH8-C2JP-5V3Q"),
                grypeGhsa("GHSA-JFH8-C2JP-5V3Q"));

        assertEquals(1, merged.size());
        assertEquals(Set.of("osv-scanner", "Grype"), Set.copyOf(merged.get(0).tools()));
    }

    @Test
    void keepsAGhsaOnlyReportApartWhenItsIdIsNotAnAliasOfTheOther() {
        List<RankedFinding> merged = merge(
                osvWithAlias(Set.of("CVE-2021-44228"), "GHSA-JFH8-C2JP-5V3Q"),
                grypeGhsa("GHSA-599F-7C49-W659"));

        assertEquals(2, merged.size());
    }

    @Test
    void doesNotMergeOnAnAliasOfAFindingThatNamesSeveralCves() {
        // The alias could belong to either CVE, and a wrong merge hides a separate piece of work.
        List<RankedFinding> merged = merge(
                osvWithAlias(Set.of("CVE-2021-44228", "CVE-2022-22965"), "GHSA-JFH8-C2JP-5V3Q"),
                grypeGhsa("GHSA-JFH8-C2JP-5V3Q"));

        assertEquals(2, merged.size());
    }
}
