package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScannerCountsTest {

    private static Finding finding(String tool, String ruleId) {
        return new Finding(tool, ruleId, Severity.HIGH, null, "m", new Location("a.txt", 1), Set.of(), Set.of(), false);
    }

    private static RankedFinding ranked(Finding f, Finding... duplicates) {
        return new RankedFinding(f, Severity.HIGH, null, null, null, null, List.of(), List.of(duplicates));
    }

    @Test
    void countsAnIssueForEveryScannerThatReportedIt() {
        Map<String, Integer> counts = ScannerCounts.of(List.of(
                ranked(finding("Trivy", "r1"), finding("grype", "r1"), finding("osv-scanner", "r1")),
                ranked(finding("Trivy", "r2"))));

        assertEquals(Map.of("Trivy", 2, "grype", 1, "osv-scanner", 1), counts);
    }

    @Test
    void listsTheScannerWithTheMostFindingsFirstAndTiesByName() {
        Map<String, Integer> counts = ScannerCounts.of(List.of(
                ranked(finding("grype", "r1")), ranked(finding("Trivy", "r2")),
                ranked(finding("Semgrep OSS", "r3")), ranked(finding("Semgrep OSS", "r4"))));

        assertEquals(List.of("Semgrep OSS", "Trivy", "grype"), List.copyOf(counts.keySet()));
    }

    @Test
    void hasNothingForAReportWithoutFindings() {
        assertTrue(ScannerCounts.of(List.of()).isEmpty());
    }

    @Test
    void countsEveryReportOfAFindingWhateverTheNamesOfItsTools() {
        Map<String, Integer> counts = ScannerCounts.of(List.of(
                ranked(finding("Trivy", "r1"), finding("Trivy", "r1-again"))));

        assertEquals(Map.of("Trivy", 2), counts);
    }
}
