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

    /** The same issue as a finding of {@link #code}, reported by another tool, which is the one shown. */
    private static RankedFinding shownByCodeQl(Finding merged) {
        Finding shown = new Finding("CodeQL", "java/sql-injection", Severity.HIGH, 8.8, "Query built from user input",
                merged.location(), Set.of("CWE-89"), Set.of(), false);
        return new RankedFinding(shown, shown.severity(), null, null, null, null, List.of(), List.of(merged));
    }

    private static String fingerprintEntry(String fingerprint) {
        return entry("\"fingerprint\": \"" + fingerprint + "\"", "2027-12-31");
    }

    @Test
    void aFingerprintWrittenDownBeforeAScannerWasAddedStillAcceptsTheMergedFinding() throws Exception {
        String before = Fingerprint.v2(List.of(SQLI)).get(SQLI);
        List<RankedFinding> ranked = List.of(shownByCodeQl(SQLI));
        Exceptions result = Exceptions.apply(file(fingerprintEntry(before)), ranked,
                Fingerprint.v2WithMerged(ranked), DAY);
        assertTrue(result.accepts(ranked.get(0)));
        assertTrue(result.stale().isEmpty());
    }

    @Test
    void theSecondOfTwoIdenticalFindingsKeepsItsFingerprintWhenItIsMerged() throws Exception {
        Finding second = code("sqli", "src/Orders.java", 80, "Possible SQL injection");
        String before = Fingerprint.v2(List.of(SQLI, second)).get(second);
        List<RankedFinding> ranked = List.of(ranked(SQLI), shownByCodeQl(second));
        Exceptions result = Exceptions.apply(file(fingerprintEntry(before)), ranked,
                Fingerprint.v2WithMerged(ranked), DAY);
        assertFalse(result.accepts(ranked.get(0)), "the first one was not approved");
        assertTrue(result.accepts(ranked.get(1)));
    }

    @Test
    void aFingerprintThatTheReportWritesForOneFindingDoesNotAlsoAcceptAMergedOne() throws Exception {
        // With the first one merged, the report numbers the second as #1.
        Finding second = code("sqli", "src/Orders.java", 80, "Possible SQL injection");
        List<RankedFinding> ranked = List.of(shownByCodeQl(SQLI), ranked(second));
        String inReport = Fingerprint.v2(ranked.stream().map(RankedFinding::finding).toList()).get(second);
        Exceptions result = Exceptions.apply(file(fingerprintEntry(inReport)), ranked,
                Fingerprint.v2WithMerged(ranked), DAY);
        assertFalse(result.accepts(ranked.get(0)));
        assertTrue(result.accepts(ranked.get(1)));
        assertEquals(List.of(1), result.covered());
    }

    @Test
    void aDependencyFingerprintAcceptsAMergedReportNextToAnotherFindingWithTheSameOne() throws Exception {
        // The value has the manifest's file name and not its folder, so two modules share it.
        Finding other = new Finding("Grype", "GHSA-jfh8-c2jp-5v3q", Severity.HIGH, 9.8,
                "A High vulnerability in java-archive package: log4j-core, version 2.14.1 was found at: /pom.xml",
                LOG4J.location(), Set.of(), LOG4J.cves(), false);
        RankedFinding merged = new RankedFinding(other, other.severity(), null, null, null, null, List.of(),
                List.of(LOG4J));
        Finding module = new Finding(LOG4J.tool(), LOG4J.ruleId(), LOG4J.severity(), LOG4J.securitySeverity(),
                LOG4J.message(), new Location("module/pom.xml", 3), Set.of(), LOG4J.cves(), false);
        List<RankedFinding> ranked = List.of(merged, ranked(module));
        Exceptions result = Exceptions.apply(file(fingerprintEntry(Fingerprint.v2(List.of(LOG4J)).get(LOG4J))),
                ranked, Fingerprint.v2WithMerged(ranked), DAY);
        assertEquals(List.of(2), result.covered());
    }

    private static Finding twoCves() {
        return new Finding("Trivy", "GHSA-aaaa-bbbb-cccc", Severity.HIGH, 7.5,
                "Package: org.example:lib\nInstalled Version: 1.0", new Location("pom.xml", 3), Set.of(),
                Set.of("CVE-2030-0001", "CVE-2030-0002"), false);
    }

    private static String cveEntry(String cve, String expires) {
        return entry("\"cve\": \"" + cve + "\", \"package\": \"org.example:lib\"", expires);
    }

    @Test
    void anExceptionForOneCveDoesNotAcceptAFindingThatHasAnotherCveWithoutOne() throws Exception {
        Finding both = twoCves();
        Exceptions result = apply(file(cveEntry("CVE-2030-0001", "2027-12-31")), DAY, both);
        assertNull(result.of(both));
        assertEquals(1, result.partial().size(), "the entry is said to accept nothing");
        assertTrue(result.stale().isEmpty(), "and it is not said to match nothing");
    }

    @Test
    void aFindingWithTwoCvesIsAcceptedWhenEveryCveHasAnException() throws Exception {
        Finding both = twoCves();
        Exceptions result = apply(file(cveEntry("CVE-2030-0001", "2027-12-31"),
                cveEntry("CVE-2030-0002", "2027-11-30")), DAY, both);
        assertTrue(result.of(both).accepts());
        assertTrue(result.partial().isEmpty());
    }

    @Test
    void whenOneOfTwoCvesHasAnExpiredExceptionTheFindingCountsAgain() throws Exception {
        Finding both = twoCves();
        Exceptions result = apply(file(cveEntry("CVE-2030-0001", "2027-12-31"),
                cveEntry("CVE-2030-0002", "2027-03-01")), DAY, both);
        assertFalse(result.of(both).accepts());
        assertTrue(result.of(both).expired());
    }

    @Test
    void anExceptionForASmallerReportDoesNotAcceptAFindingAnotherToolReportsAsCritical() throws Exception {
        Finding low = new Finding("Semgrep OSS", "weak-check", Severity.LOW, null, "Weak check",
                new Location("src/Orders.java", 40), Set.of(), Set.of(), false);
        Finding critical = new Finding("CodeQL", "java/command-injection", Severity.CRITICAL, 9.8, "Command built"
                + " from user input", low.location(), Set.of("CWE-78"), Set.of(), false);
        RankedFinding merged = new RankedFinding(critical, critical.severity(), null, null, null, null, List.of(),
                List.of(low));
        Exceptions result = Exceptions.apply(file(entry("\"rule\": \"weak-check\","
                + " \"path\": \"src/Orders.java\"", "2027-12-31")), List.of(merged),
                Fingerprint.v2WithMerged(List.of(merged)), DAY);
        assertFalse(result.accepts(merged));
        assertEquals(1, result.partial().size());
        assertTrue(result.stale().isEmpty());
    }

    @Test
    void anExceptionForTheReportThatIsShownAcceptsItWhateverTheOthersSay() throws Exception {
        Finding low = new Finding("Semgrep OSS", "weak-check", Severity.LOW, null, "Weak check",
                new Location("src/Orders.java", 40), Set.of(), Set.of(), false);
        Finding critical = new Finding("CodeQL", "java/command-injection", Severity.CRITICAL, 9.8, "Command built"
                + " from user input", low.location(), Set.of("CWE-78"), Set.of(), false);
        RankedFinding merged = new RankedFinding(critical, critical.severity(), null, null, null, null, List.of(),
                List.of(low));
        Exceptions result = Exceptions.apply(file(entry("\"rule\": \"java/command-injection\","
                + " \"path\": \"src/Orders.java\"", "2027-12-31")), List.of(merged),
                Fingerprint.v2WithMerged(List.of(merged)), DAY);
        assertTrue(result.accepts(merged));
    }

    @Test
    void aCveInTheMessageOfACodeFindingIsNotAcceptedByAnyPackage() throws Exception {
        Finding mention = new Finding("Semgrep OSS", "unsafe-eval", Severity.HIGH, null,
                "Evaluates input, see CVE-2021-44228 for the same mistake", new Location("src/Eval.java", 9),
                Set.of("CWE-95"), Set.of("CVE-2021-44228"), false);
        Exceptions result = apply(file(entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\"", "2027-12-31")),
                DAY, mention, LOG4J);
        assertNull(result.of(mention));
        assertTrue(result.of(LOG4J).accepts(), "the dependency finding of that CVE is still accepted");
    }

    /** Another tool's report of the issue of {@link #twoCves}. */
    private static Finding grype(Severity severity, Set<String> cves, Set<String> aliases) {
        return new Finding("Grype", "GHSA-aaaa-bbbb-cccc-lib", severity, null,
                "A vulnerability in java-archive package: lib, version 1.0 was found at: /pom.xml",
                new Location("pom.xml", 0), Set.of(), cves, false, null, null, aliases);
    }

    private static RankedFinding merged(Finding shown, Finding... others) {
        return new RankedFinding(shown, shown.severity(), null, null, null, null, List.of(), List.of(others));
    }

    private static Exceptions applyTo(ExceptionsFile file, RankedFinding finding) {
        return Exceptions.apply(file, List.of(finding), Fingerprint.v2WithMerged(List.of(finding)), DAY);
    }

    @Test
    void anExceptionForOneCveDoesNotAcceptTheOtherThroughAToolThatNamesOnlyTheFirst() throws Exception {
        Finding one = grype(Severity.HIGH, Set.of("CVE-2030-0001"), Set.of());
        // Whichever of the two reports is shown.
        for (RankedFinding finding : List.of(merged(twoCves(), one), merged(one, twoCves()))) {
            Exceptions first = applyTo(file(cveEntry("CVE-2030-0001", "2027-12-31")), finding);
            assertFalse(first.accepts(finding));
            assertEquals(1, first.partial().size());
            assertTrue(first.stale().isEmpty());

            Exceptions both = applyTo(file(cveEntry("CVE-2030-0001", "2027-12-31"),
                    cveEntry("CVE-2030-0002", "2027-12-31")), finding);
            assertTrue(both.accepts(finding));
            assertTrue(both.partial().isEmpty());

            Exceptions ended = applyTo(file(cveEntry("CVE-2030-0001", "2027-12-31"),
                    cveEntry("CVE-2030-0002", "2027-03-01")), finding);
            assertFalse(ended.accepts(finding), "the exception for the second one has expired");
        }
    }

    @Test
    void aFingerprintApprovesTheCvesOfItsOwnReportAndNotOneThatAnotherToolAdds() throws Exception {
        Finding one = grype(Severity.HIGH, Set.of("CVE-2030-0001"), Set.of());
        String narrow = fingerprintEntry(Fingerprint.v2(List.of(one)).get(one));
        String whole = fingerprintEntry(Fingerprint.v2(List.of(twoCves())).values().iterator().next());
        RankedFinding finding = merged(twoCves(), one);
        assertFalse(applyTo(file(narrow), finding).accepts(finding));
        assertTrue(applyTo(file(narrow, cveEntry("CVE-2030-0002", "2027-12-31")), finding).accepts(finding));
        assertTrue(applyTo(file(whole), finding).accepts(finding));
    }

    @Test
    void anExceptionForAnAdvisoryWithoutACveHoldsWhenAnotherToolGivesItsCve() throws Exception {
        Set<String> advisory = Set.of("GHSA-AAAA-BBBB-CCCC");
        Finding noCve = grype(Severity.HIGH, Set.of(), advisory);
        Finding osv = new Finding("osv-scanner", "CVE-2030-0001", Severity.HIGH, null,
                "Package 'org.example:lib@1.0' is vulnerable to 'CVE-2030-0001'", new Location("pom.xml", 3),
                Set.of(), Set.of("CVE-2030-0001"), false, null, null, advisory);
        RankedFinding finding = merged(osv, noCve);
        assertTrue(applyTo(file(fingerprintEntry(Fingerprint.v2(List.of(noCve)).get(noCve))), finding)
                .accepts(finding));
    }

    @Test
    void aLessSevereReportDoesNotApproveTheOtherCve() throws Exception {
        // The second entry names the package without its group, so it selects only Grype's low report.
        Finding low = grype(Severity.LOW, Set.of("CVE-2030-0001", "CVE-2030-0002"), Set.of());
        RankedFinding finding = merged(twoCves(), low);
        Exceptions result = applyTo(file(cveEntry("CVE-2030-0001", "2027-12-31"),
                entry("\"cve\": \"CVE-2030-0002\", \"package\": \"lib\"", "2027-12-31")), finding);
        assertFalse(result.accepts(finding));
    }

    @Test
    void aCveThatAnotherToolMentionsInTheMessageOfACodeFindingNeedsNoException() throws Exception {
        Finding mention = new Finding("CodeQL", "java/sql-injection", Severity.HIGH, null, "Like CVE-2030-0009",
                SQLI.location(), SQLI.cwes(), Set.of("CVE-2030-0009"), false);
        RankedFinding finding = merged(mention, SQLI);
        assertTrue(applyTo(file(entry("\"rule\": \"sqli\", \"path\": \"src/Orders.java\"", "2027-12-31")), finding)
                .accepts(finding));
    }
}
