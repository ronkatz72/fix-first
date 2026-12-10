package io.github.ronkatz72.fixfirst.dedupe;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PackageRefTest {

    @Test
    void readsTrivyMessages() {
        String message = "Package: com.thoughtworks.xstream:xstream\nInstalled Version: 1.4.5\n"
                + "Vulnerability CVE-2021-39144\nSeverity: HIGH\nFixed Version: 1.4.18";
        assertEquals(Optional.of(new PackageRef("com.thoughtworks.xstream:xstream", "1.4.5")),
                PackageRef.fromMessage(message));
    }

    @Test
    void readsOsvScannerMessages() {
        String message = "Package 'com.thoughtworks.xstream:xstream@1.4.5' is vulnerable to"
                + " 'CVE-2021-39144' (also known as 'GHSA-j9h8-phrw-h4fh').";
        assertEquals(Optional.of(new PackageRef("com.thoughtworks.xstream:xstream", "1.4.5")),
                PackageRef.fromMessage(message));
    }

    @Test
    void keepsTheScopeOfNpmPackages() {
        assertEquals(Optional.of(new PackageRef("@babel/traverse", "7.22.0")),
                PackageRef.fromMessage("Package '@babel/traverse@7.22.0' is vulnerable to 'CVE-2023-45133'."));
    }

    @Test
    void unknownFormatsGiveNothing() {
        assertEquals(Optional.empty(), PackageRef.fromMessage("SQL injection in user input"));
        assertEquals(Optional.empty(), PackageRef.fromMessage(""));
        assertEquals(Optional.empty(), PackageRef.fromMessage(null));
    }

    @Test
    void readsGrypeMessages() {
        assertEquals(Optional.of(new PackageRef("xstream", "1.4.5")), PackageRef.fromMessage(
                "A high vulnerability in java-archive package: xstream, version 1.4.5 was found at: /pom.xml"));
        assertEquals(Optional.of(new PackageRef("@babel/traverse", "7.22.0")), PackageRef.fromMessage(
                "A critical vulnerability in npm package: @babel/traverse, version 7.22.0 was found at: /package-lock.json"));
    }

    @Test
    void readsCheckmarxOneScaMessages() {
        assertEquals(Optional.of(new PackageRef("org.springframework:spring-beans", "5.3.17")),
                PackageRef.fromMessage("Maven-org.springframework:spring-beans-5.3.17 (CVE-2022-22965)"));
        assertEquals(Optional.of(new PackageRef("com.google.guava:guava", "33.7.2-jre")),
                PackageRef.fromMessage("Maven-com.google.guava:guava-33.7.2-jre (CVE-2023-2976)"));
        assertEquals(Optional.of(new PackageRef("lodash", "4.17.20")),
                PackageRef.fromMessage("Npm-lodash-4.17.20 (CVE-2021-23337)"));
    }

    @Test
    void matchesAGrypeArtifactWithTheFullMavenName() {
        PackageRef grype = new PackageRef("xstream", "1.4.5");
        PackageRef trivy = new PackageRef("com.thoughtworks.xstream:xstream", "1.4.5");
        assertTrue(grype.sameAs(trivy));
        assertTrue(trivy.sameAs(grype));
        assertFalse(grype.sameAs(new PackageRef("com.thoughtworks.xstream:xstream", "1.4.6")));
    }

    @Test
    void twoMavenNamesMustMatchInFull() {
        // Jackson 2 and Jackson 3: same artifact id, different groups, different libraries.
        assertFalse(new PackageRef("com.fasterxml.jackson.core:jackson-databind", "2.21.5")
                .sameAs(new PackageRef("tools.jackson.core:jackson-databind", "2.21.5")));
    }
}
