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
import io.github.ronkatz72.fixfirst.model.ManifestPath;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.report.JsonReport;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The JSON report of an earlier run, reduced to what is needed to say which findings of this
 * run are new, more urgent, less urgent or gone (#26). It labels findings and never changes
 * their ranking.
 *
 * <p>A dependency is known by its package, version and manifest, read from the report's
 * {@code package} field and never from the old message, which is scanner text whose wording
 * changes between versions. Anything else is known by its {@code fixFirst/v2} fingerprint.
 * What the baseline recorded of a known finding's urgency, its priority and whether it was
 * in CISA KEV, is what raised and lowered are measured against.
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
        /** The vulnerable thing itself was not there before. */
        NEW,
        /** A dependency that was there, with an advisory that was not. */
        DISCLOSED,
        /** Same finding, a higher priority, or in CISA KEV now and not then. */
        RAISED,
        /** Same finding, a lower priority, or no longer in CISA KEV. */
        LOWERED,
        UNCHANGED;

        public String label() {
            return name().toLowerCase(Locale.ROOT);
        }

        /**
         * Whether a finding in this state is news: not there before, or there with a new
         * advisory, or more urgent. {@code lowered} and {@code unchanged} are not, and a fixed
         * finding is not in this run at all. This is the one place that says it; the report's
         * {@code changed} value follows from it.
         */
        public boolean isNews() {
            return this == NEW || this == DISCLOSED || this == RAISED;
        }
    }

    /** How urgent a finding was in the baseline. */
    private record Prior(Severity priority, boolean kev) {
        /** For findings that are one here and several there: the most urgent of them. */
        Prior mostUrgent(Prior other) {
            return new Prior(priority.ordinal() <= other.priority.ordinal() ? priority : other.priority,
                    kev || other.kev);
        }
    }

    /** A package, and the advisories of one finding about it, in the baseline or in this run. */
    private record Known(PackageRef pkg, String manifest, Set<String> advisories, Prior prior) {
    }

    private final int findings;
    /** By {@code fixFirst/v2}, for the findings that are not dependencies. */
    private final Map<String, Prior> priors = new HashMap<>();
    /** The fingerprints of ranked findings that are not dependencies: what can become fixed. */
    private final Set<String> rankedFingerprints = new HashSet<>();
    /** How many ranked findings each scanner reported in the baseline. */
    private final Map<String, Integer> scanners = new TreeMap<>();
    /** The ranked dependency findings, for the same reason. */
    private final List<Known> rankedDependencies = new ArrayList<>();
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
    public State stateOf(RankedFinding r, String fingerprint) {
        Finding f = r.finding();
        PackageRef pkg = PackageRef.of(f).orElse(null);
        Prior was;
        if (pkg == null) {
            was = priors.get(fingerprint);
            if (was == null) {
                return State.NEW;
            }
        } else {
            String manifest = ManifestPath.normalize(f.location().uri());
            Set<String> advisories = advisories(f.cves(), f.ruleId());
            Set<String> known = new HashSet<>();
            Prior seen = null;
            boolean present = false;
            for (Known k : packages.getOrDefault(key(pkg), List.of())) {
                if (k.manifest().equals(manifest) && k.pkg().sameAs(pkg)) {
                    present = true;
                    known.addAll(k.advisories());
                    if (!Collections.disjoint(k.advisories(), advisories)) {
                        seen = seen == null ? k.prior() : seen.mostUrgent(k.prior());
                    }
                }
            }
            if (!present) {
                return State.NEW;
            }
            if (!known.containsAll(advisories)) {
                return State.DISCLOSED;
            }
            was = seen;
            if (was == null) {
                return State.UNCHANGED;
            }
        }
        // Severity is declared from CRITICAL down, so a smaller ordinal is more urgent.
        int now = r.priority().ordinal();
        int then = was.priority().ordinal();
        if (now != then) {
            return now < then ? State.RAISED : State.LOWERED;
        }
        if (r.inKev() != was.kev()) {
            return r.inKev() ? State.RAISED : State.LOWERED;
        }
        return State.UNCHANGED;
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
        ranked.forEach(r -> counts.merge(stateOf(r, v2.get(r.finding())), 1, Integer::sum));
        return counts;
    }

    /**
     * The scanners that reported ranked findings in the baseline and report nothing at all in
     * this run, with how many they reported. A scanner that did not run, or whose file was
     * empty or unreadable, looks exactly like one that found everything fixed, so the caller
     * warns: the findings would otherwise be counted as fixed and no build would fail.
     *
     * @param all this run's findings, suppressed ones too
     */
    public Map<String, Integer> silentScanners(List<RankedFinding> all) {
        Set<String> now = new HashSet<>();
        all.forEach(r -> now.addAll(r.tools()));
        Map<String, Integer> silent = new TreeMap<>(scanners);
        silent.keySet().removeAll(now);
        return silent;
    }

    /**
     * How many of the baseline's ranked findings are not in this run. A dependency finding is
     * gone when none of its advisories is reported any more for that package and manifest, so
     * a finding that lost one of two CVEs is not fixed. A finding that this run has but the
     * scanner now suppresses is not fixed either: it is hidden, not gone.
     *
     * @param all this run's findings, suppressed ones too
     * @param v2  the run's {@code fixFirst/v2} values, by finding
     */
    public int fixed(List<RankedFinding> all, Map<Finding, String> v2) {
        Set<String> fingerprints = new HashSet<>();
        Map<String, List<Known>> reported = new HashMap<>();
        for (RankedFinding r : all) {
            Finding f = r.finding();
            fingerprints.add(v2.get(f));
            PackageRef pkg = PackageRef.of(f).orElse(null);
            if (pkg != null) {
                reported.computeIfAbsent(key(pkg), k -> new ArrayList<>()).add(new Known(
                        pkg, ManifestPath.normalize(f.location().uri()), advisories(f.cves(), f.ruleId()), null));
            }
        }
        int fixed = 0;
        for (String fingerprint : rankedFingerprints) {
            if (!fingerprints.contains(fingerprint)) {
                fixed++;
            }
        }
        for (Known k : rankedDependencies) {
            boolean stillThere = reported.getOrDefault(key(k.pkg()), List.of()).stream()
                    .anyMatch(r -> r.manifest().equals(k.manifest()) && r.pkg().sameAs(k.pkg())
                            && !Collections.disjoint(r.advisories(), k.advisories()));
            if (!stillThere) {
                fixed++;
            }
        }
        return fixed;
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
            baseline.add(finding, file, true);
        }
        // There only when the earlier run used --include-suppressed. A suppressed finding was
        // there all the same, so it is not new when the suppression is removed.
        JsonNode suppressed = root.path("suppressed");
        if (!suppressed.isMissingNode() && !suppressed.isArray()) {
            throw new BaselineLoadException(file + " has a \"suppressed\" that is not an array");
        }
        for (JsonNode finding : suppressed) {
            baseline.add(finding, file, false);
        }
        return baseline;
    }

    private void add(JsonNode finding, Path file, boolean ranked) throws BaselineLoadException {
        // Reports of 0.4.0 and earlier have no "package", and before 0.4.0 no v2 either.
        // Guessing either from other fields would call old findings new, or new ones old.
        if (!finding.has("package") || !finding.path("fingerprints").path(Fingerprint.V2).isTextual()) {
            throw new BaselineLoadException(file + " has a finding without \"package\" or "
                    + Fingerprint.V2 + ", as in reports of fix-first 0.4.0 and earlier;"
                    + " make a new baseline with this version");
        }
        // What raised and lowered are measured against. A report that lacks either is
        // damaged: guessing "unchanged" would hide a finding that became urgent.
        JsonNode kev = finding.path("kev");
        if (!(kev.isNull() || kev.isObject())) {
            throw new BaselineLoadException(file + " has a finding without a valid \"kev\"");
        }
        Prior prior = new Prior(priority(finding.path("priority"), file), kev.isObject());
        if (ranked) {
            JsonNode reportedBy = finding.path("reportedBy");
            if (reportedBy.isArray()) {
                reportedBy.forEach(t -> {
                    if (t.isTextual()) {
                        scanners.merge(t.textValue(), 1, Integer::sum);
                    }
                });
            } else if (finding.path("tool").isTextual()) {
                scanners.merge(finding.path("tool").textValue(), 1, Integer::sum);
            }
        }
        String fingerprint = finding.path("fingerprints").path(Fingerprint.V2).textValue();
        JsonNode pkg = finding.get("package");
        if (pkg.isNull()) {
            priors.merge(fingerprint, prior, Prior::mostUrgent);
            if (ranked) {
                rankedFingerprints.add(fingerprint);
            }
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
        Known known = new Known(ref, ManifestPath.normalize(manifest.textValue()), advisories(ids, ruleId.textValue()), prior);
        packages.computeIfAbsent(key(ref), k -> new ArrayList<>()).add(known);
        if (ranked) {
            rankedDependencies.add(known);
        }
    }

    private static Severity priority(JsonNode node, Path file) throws BaselineLoadException {
        if (node.isTextual()) {
            for (Severity s : Severity.values()) {
                if (s.name().equalsIgnoreCase(node.textValue())) {
                    return s;
                }
            }
        }
        throw new BaselineLoadException(file + " has a finding without a valid \"priority\"");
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
