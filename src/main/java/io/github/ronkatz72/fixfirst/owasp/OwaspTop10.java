package io.github.ronkatz72.fixfirst.owasp;

import io.github.ronkatz72.fixfirst.dedupe.PackageRef;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Secrets;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * The OWASP Top 10:2025 categories of a finding, from its CWEs.
 *
 * <p>A label only: the categories never change a finding's priority or its place in the list.
 * The Top 10 is an awareness document ranked by how many applications had a weakness, not by
 * how likely or harmful a given finding is, so its order is no evidence about a finding.
 *
 * <p>The mapping is OWASP's own list of CWEs per category, in {@code top10-2025.csv} next to
 * this class. A dependency with a known vulnerability (a CVE reported for a package) is
 * CWE-1395, "Dependency on Vulnerable Third-Party Component", which OWASP maps to A03, so it is
 * labelled A03 as well as by the CWEs of the vulnerability itself. In the same way a secret found
 * by a secret scanner is CWE-798, "Use of Hard-coded Credentials", in A07.
 */
public final class OwaspTop10 {

    /** One category, for example A05:2025 Injection. */
    public record Category(String id, String name) implements Comparable<Category> {
        /** "A05:2025". */
        public String code() {
            return id + ":2025";
        }

        @Override
        public String toString() {
            return code() + " " + name;
        }

        @Override
        public int compareTo(Category other) {
            return id.compareTo(other.id);
        }
    }

    private static final Map<String, String> NAMES = Map.of(
            "A01", "Broken Access Control",
            "A02", "Security Misconfiguration",
            "A03", "Software Supply Chain Failures",
            "A04", "Cryptographic Failures",
            "A05", "Injection",
            "A06", "Insecure Design",
            "A07", "Authentication Failures",
            "A08", "Software or Data Integrity Failures",
            "A09", "Security Logging and Alerting Failures",
            "A10", "Mishandling of Exceptional Conditions");

    private static final String DEPENDENCY_CWE = "CWE-1395";
    private static final String SECRET_CWE = "CWE-798";

    /** "CWE-89" to its categories. One CWE is in one category today; a list keeps that open. */
    private static final Map<String, List<Category>> BY_CWE = load();

    private OwaspTop10() {
    }

    /** The categories of a ranked finding, including those of the reports merged into it. */
    public static List<Category> of(RankedFinding r) {
        Set<Category> categories = new TreeSet<>(of(r.finding()));
        r.duplicates().forEach(d -> categories.addAll(of(d)));
        return List.copyOf(categories);
    }

    /** The categories of one finding, in category order; empty when none of its CWEs is mapped. */
    public static List<Category> of(Finding f) {
        Set<Category> categories = new TreeSet<>(forCwes(f.cwes()));
        if (!f.cves().isEmpty() && PackageRef.fromMessage(f.message()).isPresent()) {
            categories.addAll(BY_CWE.getOrDefault(DEPENDENCY_CWE, List.of()));
        }
        if (Secrets.isSecretFinding(f.tool(), List.of())) {
            categories.addAll(BY_CWE.getOrDefault(SECRET_CWE, List.of()));
        }
        return List.copyOf(categories);
    }

    /** The categories of these CWEs, written as "CWE-89". */
    public static List<Category> forCwes(Collection<String> cwes) {
        Set<Category> categories = new TreeSet<>();
        for (String cwe : cwes) {
            categories.addAll(BY_CWE.getOrDefault(cwe, List.of()));
        }
        return List.copyOf(categories);
    }

    /** All ten, in order. */
    public static List<Category> all() {
        return NAMES.entrySet().stream()
                .map(e -> new Category(e.getKey(), e.getValue()))
                .sorted()
                .toList();
    }

    private static Map<String, List<Category>> load() {
        Map<String, List<Category>> map = new HashMap<>();
        try (InputStream in = OwaspTop10.class.getResourceAsStream("top10-2025.csv")) {
            if (in == null) {
                throw new IllegalStateException("top10-2025.csv is missing from the jar");
            }
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split(",", -1);
                String name = parts.length == 2 ? NAMES.get(parts[0]) : null;
                if (name == null || !parts[1].matches("[1-9][0-9]{0,5}")) {
                    throw new IllegalStateException("bad line in top10-2025.csv: " + line);
                }
                map.computeIfAbsent("CWE-" + parts[1], k -> new ArrayList<>()).add(new Category(parts[0], name));
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        map.replaceAll((cwe, list) -> List.copyOf(list));
        return Map.copyOf(map);
    }
}
