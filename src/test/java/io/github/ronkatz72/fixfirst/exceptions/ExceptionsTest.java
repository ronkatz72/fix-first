package io.github.ronkatz72.fixfirst.exceptions;

import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExceptionsTest {

    private static final LocalDate DAY = LocalDate.of(2027, 3, 31);

    @TempDir
    Path dir;

    private static Finding dependency(String cve, String pkg, String version) {
        return new Finding("Trivy", cve, Severity.HIGH, 7.5,
                "Package: " + pkg + "\nInstalled Version: " + version,
                new Location("pom.xml", 3), Set.of(), Set.of(cve), false);
    }

    private static Finding code(String rule, String path, int line, String message) {
        return new Finding("Semgrep OSS", rule, Severity.HIGH, null, message,
                new Location(path, line), Set.of("CWE-89"), Set.of(), false);
    }

    private static RankedFinding ranked(Finding f) {
        return new RankedFinding(f, f.severity(), null, null, null, null, List.of());
    }

    private ExceptionsFile file(String... entries) throws Exception {
        Path path = dir.resolve("exceptions.json");
        Files.writeString(path, "{\"exceptions\": [" + String.join(",", entries) + "]}", StandardCharsets.UTF_8);
        return ExceptionsFile.load(path);
    }

    private static String entry(String matcher, String expires) {
        return "{" + matcher + ", \"reason\": \"Not reachable.\", \"approvedBy\": \"A. Name\", \"expires\": \""
                + expires + "\"}";
    }

    private static Exceptions apply(ExceptionsFile file, LocalDate today, Finding... findings) {
        List<RankedFinding> ranked = List.of(findings).stream().map(ExceptionsTest::ranked).toList();
        return Exceptions.apply(file, ranked, Fingerprint.v2(List.of(findings)), today);
    }

    private static final Finding LOG4J = dependency("CVE-2021-44228", "org.apache.logging.log4j:log4j-core", "2.14.1");
    private static final Finding TEXT = dependency("CVE-2022-42889", "org.apache.commons:commons-text", "1.9");
    private static final Finding SQLI = code("sqli", "src/Orders.java", 40, "Possible SQL injection");

    @Test
    void aCveAndAPackageAcceptTheFindingOfThatCveInThatPackageOnly() throws Exception {
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2021-44228\","
                + " \"package\": \"org.apache.logging.log4j:log4j-core\"", "2027-12-31")), DAY, LOG4J, TEXT);
        assertTrue(result.of(LOG4J).accepts());
        assertEquals("A. Name", result.of(LOG4J).entry().approvedBy());
        assertNull(result.of(TEXT), "another CVE in another package is not covered");
    }

    @Test
    void aCveInAnotherPackageIsNotAcceptedByAnEntryForOnePackage() throws Exception {
        Finding other = dependency("CVE-2021-44228", "org.example:other-lib", "1.0");
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2021-44228\","
                + " \"package\": \"org.apache.logging.log4j:log4j-core\"", "2027-12-31")), DAY, LOG4J, other);
        assertNull(result.of(other));
        assertEquals(List.of(1), result.covered());
    }

    @Test
    void aStarAsThePackageAcceptsTheCveInEveryPackage() throws Exception {
        Finding other = dependency("CVE-2021-44228", "org.example:other-lib", "1.0");
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\"", "2027-12-31")),
                DAY, LOG4J, other, TEXT);
        assertEquals(2, result.covered().get(0));
        assertTrue(result.of(LOG4J).accepts() && result.of(other).accepts());
        assertNull(result.of(TEXT));
    }

    @Test
    void aVersionNarrowsTheMatchToThatVersionOfThePackage() throws Exception {
        Finding newer = dependency("CVE-2021-44228", "org.apache.logging.log4j:log4j-core", "2.15.0");
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2021-44228\","
                + " \"package\": \"org.apache.logging.log4j:log4j-core\", \"version\": \"2.14.1\"", "2027-12-31")),
                DAY, LOG4J, newer);
        assertTrue(result.of(LOG4J).accepts());
        assertNull(result.of(newer));
    }

    @Test
    void aPackageWrittenWithoutItsMavenGroupMatchesTheNameAGrypeReportWouldHaveWithoutOne() throws Exception {
        Finding grype = new Finding("Grype", "CVE-2021-44228", Severity.HIGH, 7.5,
                "A High vulnerability in java-archive package: log4j-core, version 2.14.1 was found at: /pom.xml",
                new Location("pom.xml", 0), Set.of(), Set.of("CVE-2021-44228"), false);
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2021-44228\","
                + " \"package\": \"org.apache.logging.log4j:log4j-core\"", "2027-12-31")), DAY, grype);
        assertTrue(result.of(grype).accepts());
    }

    @Test
    void aPackageWrittenWithoutAGroupDoesNotAcceptTheSameNameFromAnyGroup() throws Exception {
        Finding old = dependency("CVE-2030-0001", "com.fasterxml.jackson.core:jackson-databind", "2.9.0");
        Finding other = dependency("CVE-2030-0001", "tools.jackson.core:jackson-databind", "3.0.0");
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2030-0001\", \"package\": \"jackson-databind\"",
                "2027-12-31")), DAY, old, other);
        assertNull(result.of(old));
        assertNull(result.of(other));
        assertEquals(1, result.stale().size(), "the entry is reported, so its writer sees it matched nothing");
    }

    @Test
    void aPackageWithItsGroupAcceptsOnlyThatGroupsLibraryOfTheSameName() throws Exception {
        Finding old = dependency("CVE-2030-0001", "com.fasterxml.jackson.core:jackson-databind", "2.9.0");
        Finding other = dependency("CVE-2030-0001", "tools.jackson.core:jackson-databind", "3.0.0");
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2030-0001\","
                + " \"package\": \"com.fasterxml.jackson.core:jackson-databind\"", "2027-12-31")), DAY, old, other);
        assertTrue(result.of(old).accepts());
        assertNull(result.of(other));
    }

    @Test
    void aRuleAndAPathAcceptEveryFindingOfThatRuleInThatFileWhateverItsLine() throws Exception {
        Finding second = code("sqli", "src/Orders.java", 90, "Possible SQL injection, again");
        Finding elsewhere = code("sqli", "src/Users.java", 5, "Possible SQL injection");
        Finding otherRule = code("xss", "src/Orders.java", 12, "Possible XSS");
        Exceptions result = apply(file(entry("\"rule\": \"sqli\", \"path\": \"src/Orders.java\"", "2027-12-31")),
                DAY, SQLI, second, elsewhere, otherRule);
        assertEquals(2, result.covered().get(0), "an entry may cover several findings");
        assertTrue(result.of(SQLI).accepts() && result.of(second).accepts());
        assertNull(result.of(elsewhere));
        assertNull(result.of(otherRule));
    }

    @Test
    void aFingerprintAcceptsExactlyTheFindingThatHasIt() throws Exception {
        Finding second = code("sqli", "src/Orders.java", 90, "Possible SQL injection, again");
        String fingerprint = Fingerprint.v2(List.of(SQLI, second)).get(SQLI);
        Exceptions result = apply(file(entry("\"fingerprint\": \"" + fingerprint + "\"", "2027-12-31")),
                DAY, SQLI, second);
        assertTrue(result.of(SQLI).accepts());
        assertNull(result.of(second));
    }

    @Test
    void everyFieldThatIsGivenMustMatchSoAFingerprintAndAWrongCveMatchNothing() throws Exception {
        String fingerprint = Fingerprint.v2(List.of(LOG4J)).get(LOG4J);
        Exceptions result = apply(file(entry("\"fingerprint\": \"" + fingerprint + "\","
                + " \"cve\": \"CVE-2022-42889\", \"package\": \"*\"", "2027-12-31")), DAY, LOG4J);
        assertNull(result.of(LOG4J));
        assertEquals(1, result.stale().size());
    }

    @Test
    void anExceptionAppliesOnTheDayItExpiresAndNotOnTheDayAfter() throws Exception {
        ExceptionsFile file = file(entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\"", "2027-03-31"));
        Exceptions onTheDay = apply(file, LocalDate.of(2027, 3, 31), LOG4J);
        assertTrue(onTheDay.of(LOG4J).accepts());
        assertFalse(onTheDay.of(LOG4J).expired());
        Exceptions after = apply(file, LocalDate.of(2027, 4, 1), LOG4J);
        assertFalse(after.of(LOG4J).accepts(), "the day after, the finding counts again");
        assertTrue(after.of(LOG4J).expired());
        List<RankedFinding> all = List.of(ranked(LOG4J));
        assertEquals(1, after.expiredCount(all));
        assertEquals(0, after.acceptedCount(all));
        assertEquals(1, onTheDay.acceptedCount(all));
        assertTrue(after.stale().isEmpty(), "an expired entry that matches is not stale");
    }

    @Test
    void aValidExceptionWinsOverAnExpiredOneForTheSameFinding() throws Exception {
        ExceptionsFile file = file(
                entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\"", "2026-01-01"),
                entry("\"cve\": \"CVE-2021-44228\", \"package\": \"org.apache.logging.log4j:log4j-core\"", "2027-12-31"));
        Exceptions result = apply(file, DAY, LOG4J);
        assertTrue(result.of(LOG4J).accepts());
        assertEquals(LocalDate.of(2027, 12, 31), result.of(LOG4J).entry().expires());
    }

    @Test
    void anEntryThatMatchesNoFindingIsStaleAndOneThatMatchesIsNot() throws Exception {
        ExceptionsFile file = file(
                entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\"", "2027-12-31"),
                entry("\"cve\": \"CVE-2099-0001\", \"package\": \"*\"", "2027-12-31"));
        Exceptions result = apply(file, DAY, LOG4J);
        assertEquals(List.of(1, 0), result.covered());
        assertEquals(1, result.stale().size());
        assertEquals("CVE-2099-0001", result.stale().get(0).cve());
    }

    @Test
    void anExpiredEntryThatMatchesNoFindingIsStaleToo() throws Exception {
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2099-0001\", \"package\": \"*\"", "2020-01-01")),
                DAY, LOG4J);
        assertEquals(1, result.stale().size());
    }

    @Test
    void noExceptionsAcceptNothing() {
        assertFalse(Exceptions.NONE.accepts(ranked(LOG4J)));
        assertTrue(Exceptions.NONE.stale().isEmpty());
        assertEquals(0, Exceptions.NONE.acceptedCount(List.of(ranked(LOG4J))));
    }

    @Test
    void twoEqualFindingsAreToldApartSoOneExceptionNeverAcceptsTheOtherByAccident() throws Exception {
        Finding a = code("sqli", "src/Orders.java", 40, "Possible SQL injection");
        Finding b = code("sqli", "src/Orders.java", 80, "Possible SQL injection");
        Map<Finding, String> v2 = Fingerprint.v2(List.of(a, b));
        Exceptions result = apply(file(entry("\"fingerprint\": \"" + v2.get(b) + "\"", "2027-12-31")), DAY, a, b);
        assertNull(result.of(a));
        assertTrue(result.of(b).accepts());
    }
}
