package io.github.ronkatz72.fixfirst.owasp;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OwaspTop10Test {

    private static Finding code(String... cwes) {
        return new Finding("Semgrep OSS", "rule", Severity.HIGH, null, "m",
                new Location("src/A.java", 3), Set.of(cwes), Set.of(), false);
    }

    private static List<String> ids(List<OwaspTop10.Category> categories) {
        return categories.stream().map(OwaspTop10.Category::code).toList();
    }

    @Test
    void mapsWellKnownCwes() {
        assertEquals(List.of("A05:2025"), ids(OwaspTop10.of(code("CWE-89"))));
        assertEquals(List.of("A05:2025"), ids(OwaspTop10.of(code("CWE-79"))));
        assertEquals(List.of("A01:2025"), ids(OwaspTop10.of(code("CWE-22"))));
        assertEquals(List.of("A02:2025"), ids(OwaspTop10.of(code("CWE-611"))));
        assertEquals(List.of("A04:2025"), ids(OwaspTop10.of(code("CWE-327"))));
        assertEquals(List.of("A07:2025"), ids(OwaspTop10.of(code("CWE-798"))));
        assertEquals(List.of("A08:2025"), ids(OwaspTop10.of(code("CWE-502"))));
    }

    @Test
    void namesTheCategory() {
        OwaspTop10.Category injection = OwaspTop10.of(code("CWE-89")).get(0);
        assertEquals("Injection", injection.name());
        assertEquals("A05:2025 Injection", injection.toString());
    }

    @Test
    void severalCwesGiveSeveralCategoriesInOrderWithoutRepeats() {
        assertEquals(List.of("A01:2025", "A05:2025"), ids(OwaspTop10.of(code("CWE-89", "CWE-22", "CWE-79"))));
    }

    @Test
    void unmappedOrMissingCwesGiveNoCategory() {
        assertEquals(List.of(), OwaspTop10.of(code()));
        assertEquals(List.of(), OwaspTop10.of(code("CWE-999999")));
    }

    /** OWASP's A03 list says "CWE-447 Use of Obsolete Function"; that title is CWE-477's. */
    @Test
    void usesCwe477ForObsoleteFunctionsNot447() {
        assertEquals(List.of("A03:2025"), ids(OwaspTop10.of(code("CWE-477"))));
        assertEquals(List.of(), OwaspTop10.of(code("CWE-447")));
    }

    @Test
    void aVulnerableDependencyIsA03AsWellAsItsOwnCwes() {
        Finding dependency = new Finding("Trivy", "CVE-2021-44228", Severity.CRITICAL, 10.0,
                "Package: org.apache.logging.log4j:log4j-core\nInstalled Version: 2.14.1",
                new Location("pom.xml", 1), Set.of("CWE-502"), Set.of("CVE-2021-44228"), false);
        assertEquals(List.of("A03:2025", "A08:2025"), ids(OwaspTop10.of(dependency)));
    }

    @Test
    void aCveWithoutAPackageIsNotTreatedAsADependency() {
        Finding notDependency = new Finding("Nuclei", "CVE-2021-44228", Severity.CRITICAL, 10.0,
                "Remote code execution in the login page", new Location("https://example.test", 0),
                Set.of(), Set.of("CVE-2021-44228"), false);
        assertEquals(List.of(), OwaspTop10.of(notDependency));
    }

    @Test
    void aSecretIsA07() {
        Finding secret = new Finding("gitleaks", "aws-access-token", Severity.CRITICAL, null, "secret",
                new Location("app.properties", 12), Set.of(), Set.of(), false);
        assertEquals(List.of("A07:2025"), ids(OwaspTop10.of(secret)));
    }

    @Test
    void aMergedFindingHasTheCategoriesOfEveryReport() {
        RankedFinding merged = new RankedFinding(code("CWE-89"), Severity.HIGH, null, null, null, null,
                List.of(), List.of(code("CWE-22")));
        assertEquals(List.of("A01:2025", "A05:2025"), ids(OwaspTop10.of(merged)));
    }

    @Test
    void listsAllTenInOrder() {
        List<OwaspTop10.Category> all = OwaspTop10.all();
        assertEquals(10, all.size());
        assertEquals("A01:2025 Broken Access Control", all.get(0).toString());
        assertEquals("A10:2025 Mishandling of Exceptional Conditions", all.get(9).toString());
    }

    /** The data file is complete: 249 CWEs, each in one category, every category present. */
    @Test
    void theDataFileHasEveryCategoryAndNoCweTwice() throws Exception {
        Map<String, Integer> perCategory = new TreeMap<>();
        Set<String> seen = new java.util.HashSet<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                OwaspTop10.class.getResourceAsStream("top10-2025.csv"), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split(",");
                assertTrue(seen.add(parts[1]), "CWE-" + parts[1] + " is listed twice");
                perCategory.merge(parts[0], 1, Integer::sum);
            }
        }
        assertEquals(249, seen.size());
        assertEquals(Map.of("A01", 40, "A02", 16, "A03", 6, "A04", 32, "A05", 37,
                "A06", 39, "A07", 36, "A08", 14, "A09", 5, "A10", 24), perCategory);
    }

    @Test
    void aSecretWhoseScannerAlsoGivesCwe798IsA07Once() {
        Finding secret = new Finding("gitleaks", "aws-access-token", Severity.CRITICAL, null, "secret",
                new Location("app.properties", 12), Set.of("CWE-798"), Set.of(), false);
        assertEquals(List.of("A07:2025"), ids(OwaspTop10.of(secret)));
    }

    @Test
    void aDependencyWhoseCwesAreAlsoInA03IsA03Once() {
        Finding dependency = new Finding("Trivy", "CVE-2021-44228", Severity.CRITICAL, 10.0,
                "Package: org.apache.logging.log4j:log4j-core\nInstalled Version: 2.14.1",
                new Location("pom.xml", 1), Set.of("CWE-1395", "CWE-1104"), Set.of("CVE-2021-44228"), false);
        assertEquals(List.of("A03:2025"), ids(OwaspTop10.of(dependency)));
    }

    @Test
    void mergedReportsInTheSameCategoryGiveItOnce() {
        RankedFinding merged = new RankedFinding(code("CWE-89"), Severity.HIGH, null, null, null, null,
                List.of(), List.of(code("CWE-79"), code("CWE-89")));
        assertEquals(List.of("A05:2025"), ids(OwaspTop10.of(merged)));
    }

    /** A merged report adds A03 by being a dependency, even if the shown report is not one. */
    @Test
    void aMergedDependencyReportAddsA03() {
        Finding withoutPackage = new Finding("grype", "CVE-2021-44228", Severity.CRITICAL, 10.0,
                "no package in this message", new Location("pom.xml", 1), Set.of("CWE-502"),
                Set.of("CVE-2021-44228"), false);
        Finding withPackage = new Finding("Trivy", "CVE-2021-44228", Severity.CRITICAL, 10.0,
                "Package: org.apache.logging.log4j:log4j-core\nInstalled Version: 2.14.1",
                new Location("pom.xml", 1), Set.of(), Set.of("CVE-2021-44228"), false);
        RankedFinding merged = new RankedFinding(withoutPackage, Severity.CRITICAL, null, null, null, null,
                List.of(), List.of(withPackage));
        assertEquals(List.of("A08:2025"), ids(OwaspTop10.of(withoutPackage)));
        assertEquals(List.of("A03:2025", "A08:2025"), ids(OwaspTop10.of(merged)));
    }
}
