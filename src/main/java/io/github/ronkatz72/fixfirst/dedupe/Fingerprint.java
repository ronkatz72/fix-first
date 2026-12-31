package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * A finding's identity across runs, independent of its rank and priority. The reports write it
 * (SARIF as {@code partialFingerprints}, JSON as {@code fingerprints}), so the same issue can be
 * recognized in a later run, by GitHub code scanning or by a script.
 *
 * <p>Where {@link Duplicates} decides whether two tools reported the same issue in one run, this
 * decides whether two runs reported the same issue. The value must never change for a given
 * finding: code scanning uses it to keep an alert's history. A different way of computing it is a
 * new version next to this one, not a change to this one.
 */
public final class Fingerprint {

    /** The key the value is written under. */
    public static final String V1 = "fixFirst/v1";

    /** The key of {@link #v2}. */
    public static final String V2 = "fixFirst/v2";

    private Fingerprint() {
    }

    /**
     * SHA-256, in hex, of:
     * <ul>
     *   <li>a dependency: its CVEs, package, version and manifest file name, so the same
     *       vulnerability keeps its identity whichever tool reports it;</li>
     *   <li>anything else: tool, rule, file and line.</li>
     * </ul>
     */
    public static String v1(Finding f) {
        List<String> parts = new ArrayList<>();
        if (isDependency(f)) {
            Optional<PackageRef> pkg = PackageRef.fromMessage(f.message());
            String path = f.location().uri().replace('\\', '/');
            parts.add("dependency");
            parts.add(String.join(",", new TreeSet<>(f.cves())));
            parts.add(pkg.orElseThrow().artifact());
            parts.add(pkg.orElseThrow().version());
            parts.add(path.substring(path.lastIndexOf('/') + 1));
        } else {
            parts.add("finding");
            parts.add(f.tool());
            parts.add(f.ruleId());
            parts.add(f.location().uri());
            parts.add(Integer.toString(f.location().startLine()));
        }
        return sha256(parts);
    }

    /**
     * Version 2: an identity that does not change when a line is added above the finding, for
     * comparing two runs (#26). Computed for all findings of a run together, because two
     * findings without a line can otherwise look the same.
     *
     * <ul>
     *   <li>A dependency: the same as {@code fixFirst/v1}, which has no line in it.</li>
     *   <li>Anything else, when the scanner gave an identity of its own that does not depend on
     *       the line ({@link Finding#scannerFingerprint()}): tool, rule, file and that identity.</li>
     *   <li>Otherwise: tool, rule, file and message.</li>
     * </ul>
     *
     * <p>Findings that are still the same after that (the same rule twice in a file, with the
     * same message) are told apart by their order in the file: the first is #1, the second #2.
     * Order survives most edits that move lines; a new identical finding above the others shifts
     * them, which a comparison then sees as one added at the end.
     *
     * @return each finding's value, by identity, so equal findings in the list each get theirs
     */
    public static Map<Finding, String> v2(List<Finding> findings) {
        Map<List<String>, List<Finding>> groups = new LinkedHashMap<>();
        Map<Finding, String> values = new IdentityHashMap<>();
        for (Finding f : findings) {
            if (isDependency(f)) {
                values.put(f, v1(f));
                continue;
            }
            String path = f.location().uri().replace('\\', '/');
            List<String> key = f.scannerFingerprint() != null
                    ? List.of("scanner", f.tool(), f.ruleId(), path, f.scannerFingerprint())
                    : List.of("message", f.tool(), f.ruleId(), path, f.message());
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(f);
        }
        for (Map.Entry<List<String>, List<Finding>> group : groups.entrySet()) {
            // A stable sort: findings on the same line keep the order the scanner gave them.
            List<Finding> inFile = new ArrayList<>(group.getValue());
            inFile.sort(Comparator.comparingInt(f -> f.location().startLine()));
            for (int i = 0; i < inFile.size(); i++) {
                List<String> parts = new ArrayList<>(group.getKey());
                parts.add("#" + (i + 1));
                values.put(inFile.get(i), sha256(parts));
            }
        }
        return values;
    }

    /**
     * The {@link #v2} value of each finding as the reports write it, and also of the reports that
     * were merged into it, for finding a value that was written down before the merge: when a
     * scanner is added, its report of an issue can be the one shown, with a value of its own.
     *
     * <p>The merged reports are numbered together with the findings shown, as in a run without the
     * other scanner. Such a number can be the one that a report of this run writes for another
     * finding. A value then means what the report says, and the merged report gets none, so that
     * one value does not stand for two pieces of work.
     *
     * @return each value, by identity; a merged report without one is not in the map
     */
    public static Map<Finding, String> v2WithMerged(List<RankedFinding> ranked) {
        List<Finding> shown = ranked.stream().map(RankedFinding::finding).toList();
        Map<Finding, String> values = v2(shown);
        Set<String> numbered = new HashSet<>();
        for (Finding f : shown) {
            if (!isDependency(f)) {
                numbered.add(values.get(f));
            }
        }
        List<Finding> all = new ArrayList<>(shown);
        ranked.forEach(r -> all.addAll(r.duplicates()));
        Map<Finding, String> together = v2(all);
        for (RankedFinding r : ranked) {
            for (Finding d : r.duplicates()) {
                if (!numbered.contains(together.get(d))) {
                    values.put(d, together.get(d));
                }
            }
        }
        return values;
    }

    private static boolean isDependency(Finding f) {
        return !f.cves().isEmpty() && PackageRef.fromMessage(f.message()).isPresent();
    }

    private static String sha256(List<String> parts) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(String.join("\u0000", parts).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }
}
