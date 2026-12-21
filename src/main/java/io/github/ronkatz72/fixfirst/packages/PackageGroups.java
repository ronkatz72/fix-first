package io.github.ronkatz72.fixfirst.packages;

import io.github.ronkatz72.fixfirst.dedupe.PackageRef;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.SortedSet;
import java.util.TreeSet;

/**
 * Dependency findings grouped by package, so that a report can say "upgrade this package
 * first": the unit of work for a dependency is usually an upgrade, not a single CVE.
 *
 * <p>A group is an ecosystem, a package name and an installed version. The same package in
 * several manifests is one group that lists them all; packages that differ in group or
 * namespace stay separate; and a package whose ecosystem is unknown is grouped only with an
 * identical name. The one lenient rule is Maven's: Grype names a Java package by its artifact
 * id alone, so such a finding joins the group of the same artifact and version, but only when
 * exactly one group has it. Code findings are not grouped, and nothing here changes the ranking
 * of single findings.
 */
public final class PackageGroups {

    private PackageGroups() {
    }

    /**
     * One package at one installed version.
     *
     * @param ecosystem       {@code maven}, {@code npm} and so on, or null when it is not known
     * @param name            the name as the scanners give it; the one with a Maven group when
     *                        scanners differ on that
     * @param version         the installed version
     * @param findings        the ranked findings about it, in the order of the ranking
     * @param priority        the highest priority among them
     * @param byPriority      how many findings have each priority
     * @param vulnerabilities distinct CVE ids, or rule ids for a finding without a CVE. A
     *                        vulnerability that one scanner reports by CVE and another by GHSA
     *                        id counts twice, as aliases are not merged
     * @param knownExploited  distinct CVEs in CISA KEV that ranked a finding of the group
     * @param maxEpss         the highest EPSS score of a finding of the group, empty if none has one
     * @param manifests       the files that name the package
     * @param scanners        the tools that reported it
     */
    public record Group(String ecosystem, String name, String version, List<RankedFinding> findings,
                        Severity priority, Map<Severity, Integer> byPriority, int vulnerabilities,
                        int knownExploited, OptionalDouble maxEpss, SortedSet<String> manifests,
                        SortedSet<String> scanners) {
    }

    /**
     * @param active the findings to group, in the order of the ranking; suppressed ones are the
     *               caller's to leave out
     * @return the groups, most urgent first: highest priority, then more known exploited CVEs,
     *         then more findings, then ecosystem, name and version so the order is stable
     */
    public static List<Group> of(List<RankedFinding> active) {
        record Entry(RankedFinding finding, PackageRef pkg, String ecosystem) {
        }
        List<Entry> entries = new ArrayList<>();
        for (RankedFinding r : active) {
            Optional<PackageRef> pkg = PackageRef.of(r.finding());
            if (pkg.isPresent()) {
                entries.add(new Entry(r, pkg.get(), Ecosystem.of(r.finding()).orElse(null)));
            }
        }

        // First every name that is complete as it stands: the artifact-only Maven names of
        // Grype are the exception and join afterwards.
        Map<String, List<Entry>> groups = new LinkedHashMap<>();
        List<Entry> artifactOnly = new ArrayList<>();
        for (Entry e : entries) {
            if ("maven".equals(e.ecosystem()) && !e.pkg().name().contains(":")) {
                artifactOnly.add(e);
            } else {
                groups.computeIfAbsent(key(e.ecosystem(), e.pkg().name(), e.pkg().version()), k -> new ArrayList<>()).add(e);
            }
        }
        for (Entry e : artifactOnly) {
            List<String> candidates = groups.entrySet().stream()
                    .filter(g -> {
                        Entry first = g.getValue().get(0);
                        return "maven".equals(first.ecosystem()) && first.pkg().name().contains(":")
                                && first.pkg().sameAs(e.pkg());
                    })
                    .map(Map.Entry::getKey)
                    .toList();
            String key = candidates.size() == 1 ? candidates.get(0)
                    : key(e.ecosystem(), e.pkg().name(), e.pkg().version());
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(e);
        }

        List<Group> result = new ArrayList<>();
        for (List<Entry> members : groups.values()) {
            result.add(group(members.stream().map(Entry::finding).toList(),
                    members.get(0).ecosystem(), members.stream().map(Entry::pkg).toList()));
        }
        result.sort(Comparator
                .comparing((Group g) -> g.priority().ordinal())
                .thenComparing(Comparator.comparingInt(Group::knownExploited).reversed())
                .thenComparing(Comparator.comparingInt((Group g) -> g.findings().size()).reversed())
                .thenComparing(g -> g.ecosystem() == null ? "" : g.ecosystem())
                .thenComparing(Group::name)
                .thenComparing(Group::version));
        return result;
    }

    /** The path as a person would write it: no file:// prefix, forward slashes, no leading ./ or /. */
    private static String manifest(String uri) {
        String p = uri.replace('\\', '/');
        if (p.startsWith("file://")) {
            p = p.substring("file://".length());
        }
        while (p.startsWith("./") || p.startsWith("/")) {
            p = p.substring(p.startsWith("/") ? 1 : 2);
        }
        return p;
    }

    private static String key(String ecosystem, String name, String version) {
        return (ecosystem == null ? "?" : ecosystem) + "\u0000" + name + "\u0000" + version;
    }

    private static Group group(List<RankedFinding> findings, String ecosystem, List<PackageRef> refs) {
        Map<Severity, Integer> byPriority = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            byPriority.put(s, 0);
        }
        TreeSet<String> vulnerabilities = new TreeSet<>();
        TreeSet<String> exploited = new TreeSet<>();
        TreeSet<String> manifests = new TreeSet<>();
        TreeSet<String> scanners = new TreeSet<>();
        Double epss = null;
        for (RankedFinding r : findings) {
            Finding f = r.finding();
            byPriority.merge(r.priority(), 1, Integer::sum);
            if (f.cves().isEmpty()) {
                vulnerabilities.add(f.ruleId());
            } else {
                vulnerabilities.addAll(f.cves());
            }
            if (r.inKev()) {
                exploited.add(r.kev().cve());
            }
            if (r.epss() != null && (epss == null || r.epss() > epss)) {
                epss = r.epss();
            }
            manifests.add(manifest(f.location().uri()));
            scanners.addAll(r.tools());
        }
        // The name with a Maven group, when scanners differ on it.
        String name = refs.stream().map(PackageRef::name).filter(n -> n.contains(":")).findFirst()
                .orElse(refs.get(0).name());
        Severity top = findings.stream().map(RankedFinding::priority)
                .min(Comparator.comparingInt(Severity::ordinal)).orElseThrow();
        return new Group(ecosystem, name, refs.get(0).version(), List.copyOf(findings), top, byPriority,
                vulnerabilities.size(), exploited.size(),
                epss == null ? OptionalDouble.empty() : OptionalDouble.of(epss),
                manifests, scanners);
    }
}
