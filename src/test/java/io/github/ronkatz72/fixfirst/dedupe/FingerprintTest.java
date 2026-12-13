package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

class FingerprintTest {

    static final String CVE = "CVE-2021-39144";

    static Finding trivy(String version, int line) {
        return new Finding("Trivy", CVE, Severity.HIGH, 8.6,
                "Package: com.thoughtworks.xstream:xstream\nInstalled Version: " + version,
                new Location("pom.xml", line), Set.of(), Set.of(CVE), false);
    }

    static Finding semgrep(int line) {
        return new Finding("Semgrep OSS", "java.lang.security.audit.sqli", Severity.HIGH, null, "SQL injection",
                new Location("src/main/java/Login.java", line), Set.of("CWE-89"), Set.of(), false);
    }

    @Test
    void neverChangesForTheSameFinding() {
        // Code scanning keeps an alert's history by this value, so these must stay as they are.
        // A different computation is a new version (fixFirst/v2), not a change to v1.
        assertEquals("fixFirst/v1", Fingerprint.V1);
        assertEquals("fc238179b2567d453ecaaec37becde8bcda621131996a5524a24cc07e5f669c1",
                Fingerprint.v1(trivy("1.4.5", 333)));
        assertEquals("ef65f8a0a37a24c38a42a7747de2531e87252ea0a604120ce5390990e7a16d72",
                Fingerprint.v1(semgrep(42)));
    }

    @Test
    void aDependencyHasTheSameFingerprintWhicheverToolReportedIt() {
        Finding grype = new Finding("grype", CVE + "-xstream", Severity.HIGH, 8.5,
                "A high vulnerability in java-archive package: xstream, version 1.4.5 was found at: /pom.xml",
                new Location("/pom.xml", 1), Set.of(), Set.of(CVE), false);

        assertEquals(Fingerprint.v1(trivy("1.4.5", 333)), Fingerprint.v1(grype));
        assertEquals(Fingerprint.v1(trivy("1.4.5", 333)), Fingerprint.v1(trivy("1.4.5", 12)), "lines are ignored");
        assertNotEquals(Fingerprint.v1(trivy("1.4.5", 333)), Fingerprint.v1(trivy("1.4.6", 333)));
    }

    @Test
    void aCodeFindingDependsOnItsLine() {
        // The weakness #26 is about: a line added above the finding changes its identity.
        assertNotEquals(Fingerprint.v1(semgrep(42)), Fingerprint.v1(semgrep(43)));
    }

    static Finding semgrep(int line, String message, String scannerFingerprint) {
        return new Finding("Semgrep OSS", "java.lang.security.audit.sqli", Severity.HIGH, null, message,
                new Location("src/main/java/Login.java", line), Set.of("CWE-89"), Set.of(), false,
                scannerFingerprint);
    }

    private static String v2(Finding f) {
        return Fingerprint.v2(List.of(f)).get(f);
    }

    @Test
    void v2NeverChangesForTheSameFinding() {
        assertEquals("fixFirst/v2", Fingerprint.V2);
        assertEquals("2a7576909968d6682de605794bf0907840c483fd66df3185dfe3d47fdcc9dc29", v2(semgrep(42)));
    }

    @Test
    void v2OfACodeFindingDoesNotDependOnItsLine() {
        assertEquals(v2(semgrep(42)), v2(semgrep(43)));
        // v1 still does.
        assertNotEquals(Fingerprint.v1(semgrep(42)), Fingerprint.v1(semgrep(43)));
    }

    @Test
    void v2UsesTheScannersOwnIdentityWhenItGivesOne() {
        String lineHash = "primaryLocationLineHash=39fa2ee980eb94b0:1";
        // Same scanner identity, another line and a reworded message: the same finding.
        assertEquals(v2(semgrep(42, "SQL injection", lineHash)), v2(semgrep(60, "SQL injection via id", lineHash)));
        // Another scanner identity: another finding, even with the same message.
        assertNotEquals(v2(semgrep(42, "SQL injection", lineHash)),
                v2(semgrep(42, "SQL injection", "primaryLocationLineHash=0000000000000000:1")));
        // Without one, the message decides.
        assertNotEquals(v2(semgrep(42, "SQL injection", null)), v2(semgrep(42, "SQL injection via id", null)));
    }

    @Test
    void v2TellsSameLookingFindingsApartByTheirOrderInTheFile() {
        Finding first = semgrep(10);
        Finding second = semgrep(20);
        Map<Finding, String> before = Fingerprint.v2(List.of(second, first));

        assertNotEquals(before.get(first), before.get(second));
        // Numbered by line, not by the order the scanner listed them: the finding on line 10 is
        // #1, the value a lone finding gets, though it came second in the list.
        assertEquals(v2(semgrep(10)), before.get(first));
        assertNotEquals(v2(semgrep(20)), before.get(second));
        // Five lines added above both: each keeps its value.
        Finding firstMoved = semgrep(15);
        Finding secondMoved = semgrep(25);
        Map<Finding, String> after = Fingerprint.v2(List.of(firstMoved, secondMoved));
        assertEquals(before.get(first), after.get(firstMoved));
        assertEquals(before.get(second), after.get(secondMoved));
    }

    @Test
    void v2GivesEqualFindingsInOneRunEachTheirOwnValue() {
        Finding a = semgrep(10);
        Finding b = semgrep(10);
        assertEquals(a, b, "equal records");

        Map<Finding, String> values = Fingerprint.v2(List.of(a, b));

        assertEquals(2, values.size());
        assertNotEquals(values.get(a), values.get(b));
    }

    @Test
    void v2OfADependencyIsItsV1() {
        Finding dependency = trivy("1.4.5", 333);
        assertEquals(Fingerprint.v1(dependency), v2(dependency));
    }
}
