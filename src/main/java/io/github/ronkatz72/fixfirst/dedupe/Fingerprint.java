package io.github.ronkatz72.fixfirst.dedupe;

import io.github.ronkatz72.fixfirst.model.Finding;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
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
        Optional<PackageRef> pkg = PackageRef.fromMessage(f.message());
        if (!f.cves().isEmpty() && pkg.isPresent()) {
            String path = f.location().uri().replace('\\', '/');
            parts.add("dependency");
            parts.add(String.join(",", new TreeSet<>(f.cves())));
            parts.add(pkg.get().artifact());
            parts.add(pkg.get().version());
            parts.add(path.substring(path.lastIndexOf('/') + 1));
        } else {
            parts.add("finding");
            parts.add(f.tool());
            parts.add(f.ruleId());
            parts.add(f.location().uri());
            parts.add(Integer.toString(f.location().startLine()));
        }
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(String.join("\u0000", parts).getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }
}
