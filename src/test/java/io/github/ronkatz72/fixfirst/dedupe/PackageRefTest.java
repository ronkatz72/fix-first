package io.github.ronkatz72.fixfirst.dedupe;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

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
}
