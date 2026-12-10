package io.github.ronkatz72.fixfirst.prioritize;

import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Uses the KEV fixture (real entries: Log4Shell with ransomware use, Spring4Shell without)
 * and the EPSS fixture (illustrative scores: CVE-2022-42889 0.85, CVE-2023-34062 0.003).
 */
class PrioritizerTest {

    private static KevCatalog kev;
    private static EpssScores epss;

    @BeforeAll
    static void load() throws Exception {
        kev = KevCatalog.load(resource("/intel/kev.json"));
        epss = EpssScores.load(resource("/intel/epss.csv"));
    }

    private static Path resource(String name) throws URISyntaxException {
        return Path.of(PrioritizerTest.class.getResource(name).toURI());
    }

    private static Finding finding(String ruleId, Severity severity, Double score, String... cves) {
        return new Finding("Test", ruleId, severity, score, "m", new Location("pom.xml", 1),
                Set.of(), Set.of(cves), false);
    }

    private Prioritizer prioritizer() {
        return new Prioritizer(kev, epss, Prioritizer.DEFAULT_EPSS_THRESHOLD);
    }

    @Test
    void kevMakesAnyFindingCritical() {
        RankedFinding r = prioritizer().rank(finding("spring4shell", Severity.LOW, null, "CVE-2022-22965"));

        assertEquals(Severity.CRITICAL, r.priority());
        assertTrue(r.inKev());
        assertTrue(r.raised());
        assertEquals(List.of("in CISA KEV since 2022-04-04"), r.reasons());
    }

    @Test
    void kevReasonMentionsRansomware() {
        RankedFinding r = prioritizer().rank(finding("log4shell", Severity.CRITICAL, 10.0, "CVE-2021-44228"));

        assertFalse(r.raised(), "already critical");
        assertEquals(List.of("in CISA KEV since 2021-12-10, used in ransomware campaigns"), r.reasons());
    }

    @ParameterizedTest
    @CsvSource({
            "INFO,     LOW",
            "LOW,      MEDIUM",
            "MEDIUM,   HIGH",
            "HIGH,     CRITICAL",
            "CRITICAL, CRITICAL"
    })
    void highEpssRaisesOneLevel(Severity severity, Severity expected) {
        RankedFinding r = prioritizer().rank(finding("text4shell", severity, null, "CVE-2022-42889"));

        assertEquals(expected, r.priority());
        assertEquals("CVE-2022-42889", r.epssCve());
        assertEquals(0.85022, r.epss());
        assertEquals(severity != Severity.CRITICAL, !r.reasons().isEmpty(),
                "EPSS is only given as a reason when it changes the priority");
    }

    @Test
    void lowEpssNeverLowersPriority() {
        RankedFinding r = prioritizer().rank(finding("netty", Severity.HIGH, 7.5, "CVE-2023-34062"));

        assertEquals(Severity.HIGH, r.priority());
        assertEquals(0.00271, r.epss());
        assertTrue(r.reasons().isEmpty());
    }

    @Test
    void thresholdIsConfigurable() {
        Finding f = finding("text4shell", Severity.MEDIUM, null, "CVE-2022-42889");

        assertEquals(Severity.MEDIUM, new Prioritizer(kev, epss, 0.9).rank(f).priority());
        assertEquals(Severity.HIGH, new Prioritizer(kev, epss, 0.85022).rank(f).priority(), "inclusive");
    }

    @Test
    void findingsWithoutCvesKeepTheirSeverity() {
        RankedFinding r = prioritizer().rank(finding("sqli", Severity.HIGH, null));

        assertEquals(Severity.HIGH, r.priority());
        assertNull(r.epss());
        assertFalse(r.inKev());
    }

    @Test
    void usesTheStrongestEvidenceAmongSeveralCves() {
        RankedFinding r = prioritizer().rank(
                finding("bundle", Severity.MEDIUM, null, "CVE-2023-34062", "CVE-2022-42889", "CVE-2022-22965"));

        assertTrue(r.inKev());
        assertEquals("CVE-2022-22965", r.kev().cve());
        assertTrue(r.reasons().get(0).contains("(CVE-2022-22965)"), "names the CVE when there are several");
        assertEquals(0.94412, r.epss(), "highest EPSS of the three");
        assertEquals(0.99971, r.epssPercentile(), "percentile of the same CVE as the shown score");
    }

    @Test
    void prefersARansomwareKevEntry() {
        RankedFinding r = prioritizer().rank(
                finding("both", Severity.HIGH, null, "CVE-2022-22965", "CVE-2021-44228"));
        assertEquals("CVE-2021-44228", r.kev().cve());
    }

    @Test
    void ordersKevThenRansomwareThenEpssWithinAPriority() {
        List<RankedFinding> ranked = prioritizer().rank(List.of(
                finding("secret", Severity.CRITICAL, null),
                finding("text4shell", Severity.CRITICAL, 9.8, "CVE-2022-42889"),
                finding("spring4shell", Severity.CRITICAL, 9.8, "CVE-2022-22965"),
                finding("log4shell", Severity.CRITICAL, 10.0, "CVE-2021-44228"),
                finding("medium-kev", Severity.MEDIUM, 5.0, "CVE-2022-22965"),
                finding("high", Severity.HIGH, 8.0)));

        assertEquals(List.of("log4shell", "spring4shell", "medium-kev", "text4shell", "secret", "high"),
                ranked.stream().map(r -> r.finding().ruleId()).toList());
    }

    @Test
    void withoutIntelPriorityEqualsSeverity() {
        RankedFinding r = Prioritizer.withoutIntel().rank(finding("log4shell", Severity.MEDIUM, null, "CVE-2021-44228"));
        assertEquals(Severity.MEDIUM, r.priority());
        assertFalse(r.inKev());
    }

    @Test
    void rejectsInvalidThreshold() {
        assertThrows(IllegalArgumentException.class, () -> new Prioritizer(kev, epss, 1.5));
        assertThrows(IllegalArgumentException.class, () -> new Prioritizer(kev, epss, Double.NaN));
    }

    @ParameterizedTest
    @CsvSource({"NaN, 0.5", "1.2, 0.5", "0.5, -0.1", "0.5, NaN"})
    void rankedFindingRejectsInvalidProbabilities(double epssScore, double percentile) {
        Finding f = finding("x", Severity.LOW, null);
        assertThrows(IllegalArgumentException.class, () -> new RankedFinding(
                f, Severity.LOW, null, "CVE-2020-1234", epssScore, percentile, List.of()));
    }

    @Test
    void writesAnEpssNearOneAsAbovePoint999InTheReason(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, "cve,epss,percentile\nCVE-2021-45105,0.99999,0.9999\n");
        Prioritizer p = new Prioritizer(KevCatalog.empty(), EpssScores.load(file), Prioritizer.DEFAULT_EPSS_THRESHOLD);

        RankedFinding r = p.rank(finding("CVE-2021-45105", Severity.HIGH, 8.6, "CVE-2021-45105"));

        assertEquals(List.of("EPSS >0.999 is at or above the 0.1 threshold"), r.reasons());
    }
}
