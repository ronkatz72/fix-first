package io.github.ronkatz72.fixfirst.sarif;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IdentifiersTest {

    @Test
    void readsSemgrepStyleCweTag() {
        assertEquals(Set.of("CWE-79"),
                Identifiers.cwes(List.of("CWE-79: Improper Neutralization of Input During Web Page Generation")));
    }

    @Test
    void normalizesCodeqlZeroPaddedCwe() {
        assertEquals(Set.of("CWE-22", "CWE-23"),
                Identifiers.cwes(List.of("external/cwe/cwe-022", "external/cwe/cwe-023")));
    }

    @Test
    void readsCveCaseInsensitively() {
        assertEquals(Set.of("CVE-2021-44228"), Identifiers.cves(List.of("cve-2021-44228")));
    }

    @Test
    void readsSeveralIdentifiersFromOneText() {
        assertEquals(Set.of("CVE-2021-44228", "CVE-2021-45046"),
                Identifiers.cves(List.of("Fixes CVE-2021-44228 and CVE-2021-45046")));
    }

    @Test
    void ignoresLookalikes() {
        assertTrue(Identifiers.cwes(List.of("OWASP-A03:2021 - Injection", "mycwe-89")).isEmpty());
        assertTrue(Identifiers.cves(List.of("CVE-21-1", "XCVE-2021-44228")).isEmpty());
    }

    @Test
    void skipsNulls() {
        assertTrue(Identifiers.cwes(Arrays.asList(null, "CWE-89")).contains("CWE-89"));
    }
}
