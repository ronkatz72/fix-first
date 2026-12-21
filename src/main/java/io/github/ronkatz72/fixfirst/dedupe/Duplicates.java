package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.ManifestPath;
import io.github.ronkatz72.fixfirst.model.Secrets;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Merges findings that different tools report for the same issue, so each issue is listed once.
 *
 * <p>Two findings are the same issue only when they come from different tools and:
 * <ul>
 *   <li><b>dependencies:</b> share a CVE, or an id that the scanners give for the same
 *       vulnerability (see {@link #ids}), name the same package and version (see
 *       {@link PackageRef#sameAs}), and point to the same manifest file. Lines are ignored: some scanners give the dependency's line, others
 *       none.</li>
 *   <li><b>code:</b> share a CWE and point to the same line of the same file.</li>
 *   <li><b>secrets:</b> both come from a secret scanner and point to the same line of the same
 *       file.</li>
 * </ul>
 * Anything else is left alone. A missed duplicate costs one extra line in the report; a wrong
 * merge hides a separate piece of work, so every rule errs on the side of not merging. Findings
 * from the same tool are never merged: a tool reporting something twice usually means two rules
 * or two places. Suppressed findings are not merged either.
 *
 * <p>"Same file" allows for tools reporting paths from different roots: {@code pom.xml} and
 * {@code /home/runner/work/app/pom.xml} match, because one ends with the other at a path
 * boundary. {@code a/pom.xml} and {@code b/pom.xml} do not.
 */
public final class Duplicates {

    private enum Kind { DEPENDENCY, CODE, SECRET }

    private Duplicates() {
    }

    /**
     * @param ranked findings in the order to fix them, as returned by {@link Prioritizer#rank}
     * @return the same findings with duplicates merged into the first (most urgent) report of
     *         each issue, which lists the others in {@link RankedFinding#duplicates()}; still in
     *         {@link Prioritizer#ORDER}
     */
    public static List<RankedFinding> merge(List<RankedFinding> ranked) {
        List<Group> groups = new ArrayList<>();
        Map<String, List<Group>> byBucket = new HashMap<>();

        for (RankedFinding r : ranked) {
            Optional<String> bucket = bucket(r.finding());
            if (bucket.isEmpty()) {
                groups.add(new Group(r));
                continue;
            }
            List<Group> candidates = byBucket.computeIfAbsent(bucket.get(), k -> new ArrayList<>());
            Group match = null;
            for (Group g : candidates) {
                if (g.accepts(r.finding())) {
                    match = g;
                    break;
                }
            }
            if (match != null) {
                match.add(r.finding());
            } else {
                Group g = new Group(r);
                groups.add(g);
                candidates.add(g);
            }
        }

        List<RankedFinding> merged = new ArrayList<>(groups.size());
        for (Group g : groups) {
            merged.add(g.toRankedFinding());
        }
        merged.sort(Prioritizer.ORDER);
        return merged;
    }

    /**
     * A coarse key that every possible duplicate of the finding shares, so only findings in the
     * same bucket are compared. Empty when the finding can never be merged.
     */
    private static Optional<String> bucket(Finding f) {
        if (f.suppressed()) {
            return Optional.empty();
        }
        Optional<Kind> kind = kind(f);
        if (kind.isEmpty()) {
            return Optional.empty();
        }
        String file = fileName(f.location().uri());
        if (file.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(switch (kind.get()) {
            case DEPENDENCY -> {
                PackageRef p = PackageRef.fromMessage(f.message()).orElseThrow();
                // The artifact, not the full name: Grype gives Java packages without a group.
                yield "dep|" + file + "|" + p.artifact() + "|" + p.version();
            }
            case CODE -> "code|" + file + "|" + f.location().startLine();
            case SECRET -> "secret|" + file + "|" + f.location().startLine();
        });
    }

    private static Optional<Kind> kind(Finding f) {
        if (!ids(f).isEmpty() && PackageRef.fromMessage(f.message()).isPresent()) {
            return Optional.of(Kind.DEPENDENCY);
        }
        boolean hasLine = f.location().startLine() > 0;
        if (hasLine && Secrets.isSecretFinding(f.tool(), List.of())) {
            return Optional.of(Kind.SECRET);
        }
        if (hasLine && !f.cwes().isEmpty()) {
            return Optional.of(Kind.CODE);
        }
        return Optional.empty();
    }

    /**
     * The ids under which a finding names its vulnerability: its CVEs and the aliases that the
     * scanner gives, so that Grype's GHSA id and OSV-Scanner's CVE with the same GHSA as an alias
     * meet. A finding that names several CVEs is matched by those alone: its aliases could belong
     * to any of them, and a wrong merge hides a separate piece of work.
     */
    private static Set<String> ids(Finding f) {
        if (f.cves().size() > 1) {
            return f.cves();
        }
        Set<String> ids = new HashSet<>(f.cves());
        ids.addAll(f.aliases());
        return ids;
    }

    /** True when the two findings are the same issue; called only within a bucket. */
    static boolean sameIssue(Finding a, Finding b) {
        if (a.tool().equalsIgnoreCase(b.tool()) || a.suppressed() || b.suppressed()) {
            return false;
        }
        Optional<Kind> kind = kind(a);
        if (kind.isEmpty() || !kind.equals(kind(b))) {
            return false;
        }
        if (!samePath(a.location().uri(), b.location().uri())) {
            return false;
        }
        return switch (kind.get()) {
            case DEPENDENCY -> !Collections.disjoint(ids(a), ids(b))
                    && PackageRef.fromMessage(a.message()).orElseThrow()
                            .sameAs(PackageRef.fromMessage(b.message()).orElseThrow());
            case CODE -> a.location().startLine() == b.location().startLine()
                    && !Collections.disjoint(a.cwes(), b.cwes());
            case SECRET -> a.location().startLine() == b.location().startLine();
        };
    }

    /** Equal, or one ends with the other at a '/' boundary. Backslashes count as '/'. */
    static boolean samePath(String a, String b) {
        String x = ManifestPath.normalize(a);
        String y = ManifestPath.normalize(b);
        if (x.isEmpty() || y.isEmpty()) {
            return false;
        }
        return x.equals(y) || x.endsWith("/" + y) || y.endsWith("/" + x);
    }

    private static String fileName(String uri) {
        String p = ManifestPath.normalize(uri);
        return p.substring(p.lastIndexOf('/') + 1);
    }

    /** The first (most urgent) report of an issue and the other tools' reports of it. */
    private static final class Group {
        private final RankedFinding first;
        private final List<Finding> others = new ArrayList<>();

        Group(RankedFinding first) {
            this.first = first;
        }

        boolean accepts(Finding f) {
            if (!sameIssue(first.finding(), f)) {
                return false;
            }
            // One report per tool in a group: a second report from a tool already here is a
            // separate finding of that tool, not another tool confirming this one.
            for (Finding o : others) {
                if (o.tool().equalsIgnoreCase(f.tool())) {
                    return false;
                }
            }
            return true;
        }

        void add(Finding f) {
            others.add(f);
        }

        RankedFinding toRankedFinding() {
            if (others.isEmpty()) {
                return first;
            }
            // Show the most precise location. For a dependency some tools give no line (0) or
            // always line 1, and others the line where the dependency is declared. Among the
            // reports that tie with the first one (same severity and score), show the one with
            // the highest line, with its own message. If none of them has a line, keep the first
            // one and borrow the highest line from the other reports.
            Finding firstFinding = first.finding();
            Finding shown = firstFinding;
            for (Finding o : others) {
                if (o.severity() == firstFinding.severity()
                        && Objects.equals(o.securitySeverity(), firstFinding.securitySeverity())
                        && o.location().startLine() > shown.location().startLine()) {
                    shown = o;
                }
            }
            List<Finding> rest = new ArrayList<>();
            if (shown != firstFinding) {
                rest.add(firstFinding);
            }
            for (Finding o : others) {
                if (o != shown) {
                    rest.add(o);
                }
            }
            if (shown.location().startLine() == 0) {
                Location best = shown.location();
                for (Finding o : others) {
                    if (o.location().startLine() > best.startLine()) {
                        best = o.location();
                    }
                }
                if (best != shown.location()) {
                    shown = new Finding(shown.tool(), shown.ruleId(), shown.severity(), shown.securitySeverity(),
                            shown.message(), best, shown.cwes(), shown.cves(), shown.suppressed(),
                            shown.scannerFingerprint(), shown.ruleDescription(), shown.aliases());
                }
            }
            return new RankedFinding(shown, first.priority(), first.kev(), first.epssCve(), first.epss(),
                    first.epssPercentile(), first.reasons(), rest);
        }
    }
}
