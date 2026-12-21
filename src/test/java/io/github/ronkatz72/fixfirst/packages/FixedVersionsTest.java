package io.github.ronkatz72.fixfirst.packages;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.packages.FixedVersions.Fix;
import io.github.ronkatz72.fixfirst.packages.FixedVersions.Status;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FixedVersionsTest {

    private static Finding trivy(String message) {
        return new Finding("Trivy", "CVE-2024-0001", Severity.HIGH, null, message,
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);
    }

    private static Finding grype(String description) {
        return new Finding("grype", "CVE-2024-0001-lib", Severity.HIGH, null,
                "A high vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("/pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false, null, description);
    }

    private static final String TRIVY_START = "Package: org.example:lib\nInstalled Version: 1.0\nVulnerability CVE-2024-0001\nSeverity: HIGH\n";

    @Test
    void readsTheFixedVersionOfATrivyMessage() {
        Fix fix = FixedVersions.of(trivy(TRIVY_START + "Fixed Version: 2.15.0"));

        assertEquals(Status.FIXED, fix.status());
        assertEquals(List.of("2.15.0"), List.copyOf(fix.versions()));
    }

    @Test
    void readsSeveralFixedVersionsOfOneTrivyFindingInANaturalOrder() {
        Fix fix = FixedVersions.of(trivy(TRIVY_START + "Fixed Version: 2.15.0, 2.3.1, 2.12.2"));

        assertEquals(List.of("2.3.1", "2.12.2", "2.15.0"), List.copyOf(fix.versions()));
    }

    @Test
    void anEmptyFixedVersionOfTrivyMeansThatNoFixIsReported() {
        assertEquals(Status.NONE_REPORTED, FixedVersions.of(trivy(TRIVY_START + "Fixed Version:")).status());
        assertEquals(Status.NONE_REPORTED, FixedVersions.of(trivy(TRIVY_START + "Fixed Version: \n")).status());
    }

    @Test
    void aTrivyMessageWithoutAFixedVersionLineSaysNothingAboutAFix() {
        assertEquals(Status.UNKNOWN, FixedVersions.of(trivy(TRIVY_START)).status());
        assertEquals(Status.UNKNOWN, FixedVersions.of(trivy("Misconfiguration: Fixed Version: 1")).status(),
                "not the message of a dependency");
    }

    @Test
    void readsTheFixedVersionsOfAGrypeRuleDescription() {
        Fix fix = FixedVersions.of(grype("Version 2.14.1 is affected with an available fix in versions 2.15.0,2.12.2"));

        assertEquals(Status.FIXED, fix.status());
        assertEquals(List.of("2.12.2", "2.15.0"), List.copyOf(fix.versions()));
    }

    @Test
    void grypeSayingThatThereIsNoFixIsNotTheSameAsSayingNothing() {
        assertEquals(Status.NONE_REPORTED,
                FixedVersions.of(grype("Version 2.14.1 is affected with no fixes reported yet")).status());
        assertEquals(Status.UNKNOWN, FixedVersions.of(grype(null)).status());
        assertEquals(Status.UNKNOWN, FixedVersions.of(grype("Version 2.14.1 is affected")).status());
    }

    @Test
    void scannersThatNameNoFixedVersionAreUnknown() {
        Finding osv = new Finding("osv-scanner", "CVE-2024-0001", Severity.HIGH, null,
                "Package 'org.example:lib@1.0' is vulnerable to CVE-2024-0001 (Fixed Version: 9.9)",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2024-0001"), false);

        assertEquals(Status.UNKNOWN, FixedVersions.of(osv).status());
    }

    @Test
    void ignoresTextThatIsNotAListOfVersions() {
        assertEquals(Status.UNKNOWN,
                FixedVersions.of(trivy(TRIVY_START + "Fixed Version: see https://example.org/advisory now")).status());
        assertEquals(Status.UNKNOWN,
                FixedVersions.of(trivy(TRIVY_START + "Fixed Version: " + "9".repeat(80))).status());
    }

    @Test
    void cutsAFullStopAfterTheLastGrypeVersion() {
        Fix fix = FixedVersions.of(grype("Version 2.14.1 is affected with an available fix in versions 2.15.0, 2.12.2."));

        assertEquals(List.of("2.12.2", "2.15.0"), List.copyOf(fix.versions()));
    }

    @Test
    void keepsPreReleaseQualifiersOfAGrypeVersion() {
        Fix fix = FixedVersions.of(grype("Version 1.0 is affected with an available fix in versions 2.0.0-beta.1, 1.2.3-rc1"));

        assertEquals(Status.FIXED, fix.status());
        assertEquals(Set.of("2.0.0-beta.1", "1.2.3-rc1"), Set.copyOf(fix.versions()));
    }

    @Test
    void aSentenceAfterTheGrypeVersionsMakesItUnknownInsteadOfGuessing() {
        assertEquals(Status.UNKNOWN, FixedVersions.of(
                grype("Version 1.0 is affected with an available fix in versions 2.15.0. See the advisory")).status());
    }

    @Test
    void aMultiLineGrypeDescriptionIsUnknownInsteadOfGuessing() {
        assertEquals(Status.UNKNOWN, FixedVersions.of(
                grype("Version 1.0 is affected with an available fix in versions 2.15.0\nMore text")).status());
    }

    @Test
    void ordersVersionsByTheirNumbers() {
        Fix fix = FixedVersions.of(trivy(TRIVY_START + "Fixed Version: 1.10.0, 1.9, 1.9.1, 1.2"));

        assertEquals(List.of("1.2", "1.9", "1.9.1", "1.10.0"), List.copyOf(fix.versions()));
    }
}
