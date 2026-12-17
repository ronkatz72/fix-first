package io.github.ronkatz72.fixfirst.baseline;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.dedupe.PackageRef;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.report.JsonReport;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * The JSON report of an earlier run, reduced to what is needed to say which findings of this
 * run are new (#26). It labels findings and never changes their ranking.
 *
 * <p>A dependency is known by its package, version and manifest, read from the report's
 * {@code package} field and never from the old message, which is scanner text whose wording
 * changes between versions. Anything else is known by its {@code fixFirst/v2} fingerprint.
 *
 * <p>The file is untrusted input like any other, and is rejected as a whole when any part of
 * it cannot be used: a finding left out would later be reported as new.
 */
public final class Baseline {

    /** The same limit as for a scanner's file. */
    public static final long DEFAULT_MAX_BYTES = 200L * 1024 * 1024;

    private static final int MAX_NESTING_DEPTH = 64;

    /** What this run's finding is, compared with the baseline. */
    public enum State {
        NEW, DISCLOSED, UNCHANGED;

        public String label() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    /** A package of the baseline and the advisory one of its findings was about. */
    private record Known(PackageRef pkg, String manifest, Set<String> advisories) {
    }

    private final int findings;
    private final Set<String> fingerprints = new HashSet<>();
    /** By artifact and version, which every match of {@link PackageRef#sameAs} shares. */
    private final Map<String, List<Known>> packages = new HashMap<>();

    private Baseline(int findings) {
        this.findings = findings;
    }

    /** The number of ranked findings in the baseline, suppressed ones not counted. */
    public int findings() {
        return findings;
    }

    /** @param fingerprint the finding's {@code fixFirst/v2} value in this run */
    public State stateOf(Finding f, String fingerprint) {
        PackageRef pkg = PackageRef.of(f).orElse(null);
        if (pkg == null) {
            return fingerprints.contains(fingerprint) ? State.UNCHANGED : State.NEW;
        }
        String manifest = normalize(f.location().uri());
        Set<String> known = new HashSet<>();
        boolean present = false;
        for (Known k : packages.getOrDefault(key(pkg), List.of())) {
            if (k.manifest().equals(manifest) && k.pkg().sameAs(pkg)) {
                present = true;
                known.addAll(k.advisories());
            }
        }
        if (!present) {
            return State.NEW;
        }
        return known.containsAll(advisories(f.cves(), f.ruleId())) ? State.UNCHANGED : State.DISCLOSED;
    }

    /**
     * @param ranked this run's findings to count
     * @param v2     the run's {@code fixFirst/v2} values, by finding
     * @return every state, zero included
     */
    public Map<State, Integer> count(List<RankedFinding> ranked, Map<Finding, String> v2) {
        Map<State, Integer> counts = new EnumMap<>(State.class);
        for (State s : State.values()) {
            counts.put(s, 0);
        }
        ranked.forEach(r -> counts.merge(stateOf(r.finding(), v2.get(r.finding())), 1, Integer::sum));
        return counts;
    }

    public static Baseline load(Path file) throws BaselineLoadException {
        return load(file, DEFAULT_MAX_BYTES);
    }

    public static Baseline load(Path file, long maxBytes) throws BaselineLoadException {
        JsonNode root;
        try {
            if (!Files.isRegularFile(file)) {
                throw new BaselineLoadException("Baseline is not a regular file: " + file);
            }
            long size = Files.size(file);
            if (size > maxBytes) {
                throw new BaselineLoadException(
                        "Baseline too large (" + size + " bytes, limit " + maxBytes + "): " + file);
            }
            try (InputStream in = Files.newInputStream(file)) {
                root = mapper(maxBytes).readTree(in);
            }
        } catch (StreamConstraintsException e) {
            throw new BaselineLoadException(file + " is over a limit of the parser: " + e.getOriginalMessage(), e);
        } catch (JacksonException e) {
            throw new BaselineLoadException(file + " is not valid JSON: " + e.getOriginalMessage(), e);
        } catch (IOException e) {
            throw new BaselineLoadException("Cannot read " + file + ": " + e.getMessage(), e);
        }

        if (root == null || !JsonReport.FORMAT.equals(root.path("format").textValue())) {
            throw new BaselineLoadException(file + " is not a fix-first JSON report with format \""
                    + JsonReport.FORMAT + "\" (make one with --format json)");
        }
        JsonNode ranked = root.path("findings");
        if (!ranked.isArray()) {
            throw new BaselineLoadException(file + " has no \"findings\" array");
        }
        Baseline baseline = new Baseline(ranked.size());
        for (JsonNode finding : ranked) {
            baseline.add(finding, file);
        }
        // There only when the earlier run used --include-suppressed. A suppressed finding was
        // there all the same, so it is not new when the suppression is removed.
        JsonNode suppressed = root.path("suppressed");
        if (!suppressed.isMissingNode() && !suppressed.isArray()) {
            throw new BaselineLoadException(file + " has a \"suppressed\" that is not an array");
        }
        for (JsonNode finding : suppressed) {
            baseline.add(finding, file);
        }
        return baseline;
    }

    private void add(JsonNode finding, Path file) throws BaselineLoadException {
        // Reports of 0.4.0 and earlier have no "package", and before 0.4.0 no v2 either.
        // Guessing either from other fields would call old findings new, or new ones old.
        if (!finding.has("package") || !finding.path("fingerprints").path(Fingerprint.V2).isTextual()) {
            throw new BaselineLoadException(file + " has a finding without \"package\" or "
                    + Fingerprint.V2 + ", as in reports of fix-first 0.4.0 and earlier;"
                    + " make a new baseline with this version");
        }
        fingerprints.add(finding.path("fingerprints").path(Fingerprint.V2).textValue());
        JsonNode pkg = finding.get("package");
        if (pkg.isNull()) {
            return;
        }
        JsonNode name = pkg.path("name");
        JsonNode version = pkg.path("version");
        JsonNode manifest = pkg.path("manifest");
        JsonNode cves = finding.path("cves");
        JsonNode ruleId = finding.path("ruleId");
        if (!name.isTextual() || !version.isTextual() || !manifest.isTextual()
                || !cves.isArray() || !ruleId.isTextual()) {
            throw new BaselineLoadException(file + " has a dependency finding with missing or malformed fields");
        }
        List<String> ids = new ArrayList<>();
        for (JsonNode cve : cves) {
            // asText() would turn a number into an id, and an object into an empty one.
            if (!cve.isTextual()) {
                throw new BaselineLoadException(file + " has a \"cves\" entry that is not a string");
            }
            ids.add(cve.textValue());
        }
        PackageRef ref = new PackageRef(name.textValue(), version.textValue());
        packages.computeIfAbsent(key(ref), k -> new ArrayList<>()).add(new Known(
                ref, normalize(manifest.textValue()), advisories(ids, ruleId.textValue())));
    }

    private static String key(PackageRef p) {
        return p.artifact() + "@" + p.version();
    }

    /** The CVEs, or the rule id of an advisory that has none. */
    private static Set<String> advisories(Iterable<String> cves, String ruleId) {
        Set<String> ids = new HashSet<>();
        cves.forEach(ids::add);
        if (ids.isEmpty()) {
            ids.add(ruleId);
        }
        return ids;
    }

    /**
     * Forward slashes, without a leading "./" or "/", as Grype writes it. Unlike duplicate
     * merging, one path ending in the other is not enough: a package added to
     * {@code module/pom.xml} is new even when the root {@code pom.xml} already had it.
     */
    private static String normalize(String uri) {
        String p = uri.replace('\\', '/');
        while (p.startsWith("./") || p.startsWith("/")) {
            p = p.substring(p.startsWith("/") ? 1 : 2);
        }
        return p;
    }

    private static ObjectMapper mapper(long maxBytes) {
        JsonFactory factory = JsonFactory.builder()
                // Which of two "findings" keys counts would otherwise be the parser's choice.
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(MAX_NESTING_DEPTH)
                        .maxDocumentLength(maxBytes)
                        .build())
                .build();
        return JsonMapper.builder(factory)
                .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .build();
    }
}
