package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import org.junit.jupiter.api.Test;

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
}
