package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.ronkatz72.fixfirst.baseline.Baseline;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.dedupe.PackageRef;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionEntry;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.RunCoverage;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.owasp.OwaspTop10;
import io.github.ronkatz72.fixfirst.packages.PackageGroups;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Collection;
import java.util.EnumMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

/**
 * The report as JSON, for scripts and dashboards. The layout is versioned by the top-level
 * {@code "format"} field and documented in docs/json-format.md; fields are only added within
 * a version.
 *
 * <p>Values are written as the scanners gave them, escaped as JSON requires. Unlike the text
 * report, nothing is shortened or cleaned for a terminal: this output is data, and whatever
 * displays it is responsible for how.
 */
public final class JsonReport implements ReportFormat {

    /** The value of the top-level "format" field. */
    public static final String FORMAT = "fix-first/1";

    static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    /** Use {@link ReportFormat#named}. */
    JsonReport() {
    }

    @Override
    public void write(List<RankedFinding> ranked, ReportContext context, OutputStream out) throws IOException {
        writeTo(report(ranked, context), out);
    }

    /** Pretty-printed UTF-8 JSON with a final newline; the stream is left open. */
    static void writeTo(ObjectNode root, OutputStream out) throws IOException {
        ObjectMapper mapper = new ObjectMapper()
                .enable(SerializationFeature.INDENT_OUTPUT)
                .disable(JsonGenerator.Feature.AUTO_CLOSE_TARGET);
        mapper.writeValue(out, root);
        out.write('\n');
        out.flush();
    }

    static ObjectNode report(List<RankedFinding> ranked, ReportContext context) {
        return report(ranked, context, FixFirstVersion.get());
    }

    /** @param version fix-first's version, or empty when unknown (a dev build): then null */
    static ObjectNode report(List<RankedFinding> ranked, ReportContext context, String version) {
        List<RankedFinding> active = ranked.stream().filter(r -> !r.finding().suppressed()).toList();
        List<RankedFinding> suppressed = ranked.stream().filter(r -> r.finding().suppressed()).toList();
        Map<Finding, String> v2 = fingerprintsV2(ranked);

        ObjectNode root = NODES.objectNode();
        root.put("format", FORMAT);
        // The fix-first that made the report, since ranking and fingerprints can change.
        root.put("fixFirstVersion", version.isEmpty() ? null : version);
        // Only when given, like "baseline": a report without these options stays as it was.
        if (context.run() != null) {
            root.set("run", run(context.run()));
        }
        ObjectNode summary = summary(active, suppressed.size());
        Baseline baseline = context.baseline();
        if (baseline != null) {
            summary.set("baseline", comparison(baseline, active, ranked, v2));
        }
        Exceptions exceptions = context.exceptions();
        if (exceptions.used()) {
            summary.set("exceptions", exceptionCounts(exceptions, active));
        }
        root.set("summary", summary);
        root.set("intel", intel(context));
        root.set("coverage", coverage(context));
        root.set("inputs", inputs(context.inputs()));
        // Only when an exceptions file was given, like "baseline": a report without it stays as it was.
        if (exceptions.used()) {
            root.set("exceptions", exceptionEntries(exceptions));
        }

        ArrayNode findings = root.putArray("findings");
        int rank = 1;
        for (RankedFinding r : active) {
            ObjectNode node = NODES.objectNode();
            node.put("rank", rank++);
            node.setAll(finding(r, v2));
            putState(node, baseline, r, v2);
            putException(node, exceptions, r);
            findings.add(node);
        }
        root.set("packages", packages(active, v2, context.kevCatalog()));
        if (context.includeSuppressed()) {
            ArrayNode list = root.putArray("suppressed");
            for (RankedFinding r : suppressed) {
                ObjectNode node = finding(r, v2);
                putState(node, baseline, r, v2);
                putException(node, exceptions, r);
                list.add(node);
            }
        }
        return root;
    }

    /** Where the report came from. A value that was not given is null, so the three keys are always there. */
    static ObjectNode run(RunInfo run) {
        ObjectNode node = NODES.objectNode();
        node.put("date", run.date());
        node.put("id", run.id());
        node.put("commit", run.commit());
        return node;
    }

    /**
     * How many findings the baseline had, how many of this run's are in each state, and how
     * many of the baseline's are gone. {@code changed} is true if any of this run's findings is
     * news ({@link Baseline.State#isNews()}); suppressed findings are not counted, as in the states.
     */
    private static ObjectNode comparison(Baseline baseline, List<RankedFinding> active,
                                         List<RankedFinding> all, Map<Finding, String> v2) {
        ObjectNode node = NODES.objectNode();
        node.put("findings", baseline.findings());
        Map<Baseline.State, Integer> counts = baseline.count(active, v2);
        counts.forEach((state, n) -> node.put(state.label(), n));
        node.put("fixed", baseline.fixed(all, v2));
        node.put("changed", counts.entrySet().stream().anyMatch(e -> e.getKey().isNews() && e.getValue() > 0));
        return node;
    }

    private static void putState(ObjectNode node, Baseline baseline, RankedFinding r, Map<Finding, String> v2) {
        if (baseline != null) {
            node.put("baseline", baseline.stateOf(r, v2.get(r.finding())).label());
        }
    }

    /**
     * How many of the findings in the report are accepted, how many have an exception that
     * expired (and count again), how many entries of the file match no finding at all, and how
     * many name a finding but cannot accept it.
     */
    private static ObjectNode exceptionCounts(Exceptions exceptions, List<RankedFinding> active) {
        ObjectNode node = NODES.objectNode();
        node.put("accepted", exceptions.acceptedCount(active));
        node.put("expired", exceptions.expiredCount(active));
        node.put("stale", exceptions.stale().size());
        node.put("partial", exceptions.partial().size());
        return node;
    }

    /**
     * The entries of the exceptions file, in its order, each with how many findings it matched.
     * A value the entry does not use is null, so every key is always there. {@code stale} is true
     * for an entry that names no finding, and {@code partial} for one that names a finding and
     * accepts none, which is still needed.
     */
    private static ArrayNode exceptionEntries(Exceptions exceptions) {
        ArrayNode list = NODES.arrayNode();
        for (int i = 0; i < exceptions.entries().size(); i++) {
            ExceptionEntry e = exceptions.entries().get(i);
            ObjectNode node = list.addObject();
            node.put("fingerprint", e.fingerprint());
            node.put("cve", e.cve());
            node.put("package", e.pkg());
            node.put("version", e.version());
            node.put("rule", e.rule());
            node.put("path", e.path());
            node.put("reason", e.reason());
            node.put("approvedBy", e.approvedBy());
            node.put("expires", e.expires().toString());
            node.put("ticket", e.ticket());
            node.put("matches", exceptions.covered().get(i));
            node.put("stale", exceptions.isStale(i));
            node.put("partial", exceptions.isPartial(i));
        }
        return list;
    }

    /**
     * Whether an exception accepts the finding, or has expired. Written as null for a finding
     * with none, and only when an exceptions file was given.
     */
    static void putException(ObjectNode node, Exceptions exceptions, RankedFinding r) {
        if (!exceptions.used()) {
            return;
        }
        Exceptions.Applied applied = exceptions.of(r.finding());
        if (applied == null) {
            node.putNull("exception");
            return;
        }
        ObjectNode exception = node.putObject("exception");
        exception.put("state", applied.accepts() ? "accepted" : "expired");
        exception.put("reason", applied.entry().reason());
        exception.put("approvedBy", applied.entry().approvedBy());
        exception.put("expires", applied.entry().expires().toString());
        exception.put("ticket", applied.entry().ticket());
    }

    private static ObjectNode summary(List<RankedFinding> active, int suppressed) {
        Map<Severity, Integer> byPriority = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) {
            byPriority.put(s, 0);
        }
        active.forEach(r -> byPriority.merge(r.priority(), 1, Integer::sum));

        ObjectNode summary = NODES.objectNode();
        summary.put("findings", active.size());
        ObjectNode counts = summary.putObject("byPriority");
        byPriority.forEach((s, n) -> counts.put(name(s), n));
        summary.put("knownExploited", active.stream().filter(RankedFinding::inKev).count());
        summary.put("raised", active.stream().filter(RankedFinding::raised).count());
        summary.put("duplicatesMerged", active.stream().mapToInt(r -> r.duplicates().size()).sum());
        // As each scanner reported them, so an issue that several reported counts for each.
        ObjectNode byTool = summary.putObject("byTool");
        ScannerCounts.of(active).forEach(byTool::put);
        summary.put("suppressed", suppressed);
        // Every category, zero included, so a dashboard always finds all ten keys. A finding in
        // two categories counts in both; "none" counts findings in no category.
        ObjectNode owasp = summary.putObject("owaspTop10");
        OwaspTop10.all().forEach(c -> owasp.put(c.code(), 0));
        int none = 0;
        for (RankedFinding r : active) {
            List<OwaspTop10.Category> categories = OwaspTop10.of(r);
            if (categories.isEmpty()) {
                none++;
            }
            categories.forEach(c -> owasp.put(c.code(), owasp.get(c.code()).asInt() + 1));
        }
        owasp.put("none", none);
        return summary;
    }

    /**
     * What each scanner run says about itself, one entry for each run of the input, in order. A
     * part the run does not report is null, which is not the same as zero or as failed.
     */
    static ArrayNode coverage(ReportContext context) {
        ArrayNode list = NODES.arrayNode();
        for (RunCoverage run : context.coverage()) {
            ObjectNode node = list.addObject();
            node.put("tool", run.tool());
            node.put("status", run.status().label());
            putInt(node, "results", run.results());
            if (run.succeeded() == null) {
                node.putNull("executionSuccessful");
            } else {
                node.put("executionSuccessful", run.succeeded());
            }
            if (run.errors() == null) {
                node.putNull("notifications");
            } else {
                ObjectNode notifications = node.putObject("notifications");
                notifications.put("errors", run.errors());
                notifications.put("warnings", run.warnings());
                notifications.put("notes", run.notes());
            }
            putInt(node, "artifacts", run.artifacts());
        }
        return list;
    }

    /**
     * The hashes of the inputs. A KEV or EPSS file that was not given is null, and a file name that
     * is not known is null.
     */
    static ObjectNode inputs(Inputs inputs) {
        ObjectNode node = NODES.objectNode();
        ArrayNode sarif = node.putArray("sarif");
        for (Inputs.Sarif file : inputs.sarif()) {
            ObjectNode entry = sarif.addObject();
            if (file.name() == null) {
                entry.putNull("name");
            } else {
                entry.put("name", file.name());
            }
            entry.put("sha256", file.sha256());
        }
        putHash(node, "kev", inputs.kev());
        putHash(node, "epss", inputs.epss());
        // Only when given, so that the inputs of a report without exceptions stay as they were.
        if (inputs.exceptions() != null) {
            putHash(node, "exceptions", inputs.exceptions());
        }
        return node;
    }

    private static void putHash(ObjectNode node, String key, String sha256) {
        if (sha256 == null) {
            node.putNull(key);
        } else {
            node.putObject(key).put("sha256", sha256);
        }
    }

    private static void putInt(ObjectNode node, String key, Integer value) {
        if (value == null) {
            node.putNull(key);
        } else {
            node.put(key, value.intValue());
        }
    }

    private static ObjectNode intel(ReportContext context) {
        ObjectNode intel = NODES.objectNode();
        if (context.kev() == null) {
            intel.putNull("kev");
        } else {
            ObjectNode kev = intel.putObject("kev");
            kev.put("version", context.kev().version());
            kev.put("cves", context.kev().cves());
        }
        if (context.epss() == null) {
            intel.putNull("epss");
        } else {
            ObjectNode epss = intel.putObject("epss");
            epss.put("scoreDate", context.epss().scoreDate());
            epss.put("cves", context.epss().cves());
            epss.put("threshold", context.epss().threshold());
        }
        return intel;
    }

    /** One finding with its ranking data; also used for the SARIF result properties. */
    /** {@code fixFirst/v2} for every finding of the run, suppressed ones included. */
    static Map<Finding, String> fingerprintsV2(List<RankedFinding> ranked) {
        return Fingerprint.v2(ranked.stream().map(RankedFinding::finding).toList());
    }

    /** @param v2 the run's {@code fixFirst/v2} values, from {@link #fingerprintsV2} */
    static ObjectNode finding(RankedFinding r, Map<Finding, String> v2) {
        Finding f = r.finding();
        ObjectNode node = NODES.objectNode();
        node.put("priority", name(r.priority()));
        node.put("severity", name(f.severity()));
        putScore(node, "score", f.securitySeverity());
        node.put("raised", r.raised());
        node.put("tool", f.tool());
        node.put("ruleId", f.ruleId());
        node.put("message", f.message());
        node.set("location", location(f));
        // Written as null for other findings, so a later run can tell this report from one
        // made before the field existed.
        node.set("package", dependency(f));
        // Keyed by version, as in SARIF's partialFingerprints: v1 as in the SARIF report, v2
        // for comparing runs, without the line of a code finding.
        ObjectNode fingerprints = node.putObject("fingerprints");
        fingerprints.put(Fingerprint.V1, Fingerprint.v1(f));
        fingerprints.put(Fingerprint.V2, v2.get(f));
        node.set("cves", strings(new TreeSet<>(f.cves())));
        node.set("cwes", strings(new TreeSet<>(f.cwes())));
        ArrayNode owasp = node.putArray("owaspTop10");
        for (OwaspTop10.Category c : OwaspTop10.of(r)) {
            owasp.addObject().put("id", c.code()).put("name", c.name());
        }
        node.set("kev", kev(r.kev()));
        node.set("epss", epss(r));
        node.set("reasons", strings(r.reasons()));
        node.set("reportedBy", strings(r.tools()));
        ArrayNode duplicates = node.putArray("duplicates");
        for (Finding d : r.duplicates()) {
            ObjectNode dup = duplicates.addObject();
            dup.put("tool", d.tool());
            dup.put("ruleId", d.ruleId());
            dup.put("severity", name(d.severity()));
            putScore(dup, "score", d.securitySeverity());
            dup.put("message", d.message());
            dup.set("location", location(d));
        }
        return node;
    }

    /** Version of the {@code packages} section, which changes independently of the report. */
    static final int PACKAGES_SCHEMA = 1;

    /**
     * Dependency findings grouped by package, most urgent first. A group points to its findings
     * by their {@code fixFirst/v2} fingerprint, and does not replace them.
     */
    private static ObjectNode packages(List<RankedFinding> active, Map<Finding, String> v2, KevCatalog kevCatalog) {
        ObjectNode node = NODES.objectNode();
        node.put("schema", PACKAGES_SCHEMA);
        ArrayNode groups = node.putArray("groups");
        for (PackageGroups.Group g : PackageGroups.of(active, kevCatalog)) {
            ObjectNode group = groups.addObject();
            group.put("ecosystem", g.ecosystem());
            group.put("name", g.name());
            group.put("version", g.version());
            group.put("priority", name(g.priority()));
            group.put("findings", g.findings().size());
            group.put("vulnerabilities", g.vulnerabilities());
            ObjectNode byPriority = group.putObject("byPriority");
            g.byPriority().forEach((s, n) -> byPriority.put(name(s), n));
            group.put("knownExploited", g.knownExploited());
            // Missing stays missing: a package whose findings have no EPSS score is not 0.
            if (g.maxEpss().isPresent()) {
                group.put("maxEpss", g.maxEpss().getAsDouble());
            } else {
                group.putNull("maxEpss");
            }
            group.set("manifests", strings(g.manifests()));
            group.set("scanners", strings(g.scanners()));
            // As each scanner reported them: the versions differ by vulnerability, and no field
            // here says that one upgrade resolves every finding of the package.
            ArrayNode fixes = group.putArray("fixedVersions");
            for (PackageGroups.ScannerFix fix : g.fixes()) {
                ObjectNode entry = fixes.addObject();
                entry.put("scanner", fix.scanner());
                entry.set("versions", strings(fix.versions()));
                entry.put("findingsWithFix", fix.withFix());
                entry.put("noFixReported", fix.noFixReported());
                entry.put("noInformation", fix.noInformation());
            }
            ArrayNode fingerprints = group.putArray("fingerprints");
            g.findings().forEach(r -> fingerprints.add(v2.get(r.finding())));
        }
        return node;
    }

    /** The identity of a dependency, so that a comparison does not have to parse messages. */
    private static ObjectNode dependency(Finding f) {
        return PackageRef.of(f).map(p -> NODES.objectNode()
                        .put("name", p.name())
                        .put("version", p.version())
                        .put("manifest", f.location().uri()))
                .orElse(null);
    }

    private static ObjectNode location(Finding f) {
        ObjectNode location = NODES.objectNode();
        location.put("uri", f.location().uri());
        if (f.location().startLine() > 0) {
            location.put("line", f.location().startLine());
        } else {
            location.putNull("line");
        }
        return location;
    }

    private static ObjectNode kev(KevCatalog.Entry entry) {
        if (entry == null) {
            return null;
        }
        ObjectNode kev = NODES.objectNode();
        kev.put("cve", entry.cve());
        kev.put("dateAdded", entry.dateAdded() == null ? null : entry.dateAdded().toString());
        kev.put("dueDate", entry.dueDate() == null ? null : entry.dueDate().toString());
        kev.put("ransomware", entry.ransomware());
        return kev;
    }

    private static ObjectNode epss(RankedFinding r) {
        if (r.epss() == null) {
            return null;
        }
        ObjectNode epss = NODES.objectNode();
        epss.put("cve", r.epssCve());
        epss.put("score", r.epss());
        if (r.epssPercentile() == null) {
            epss.putNull("percentile");
        } else {
            epss.put("percentile", r.epssPercentile());
        }
        return epss;
    }

    private static void putScore(ObjectNode node, String field, Double score) {
        if (score == null) {
            node.putNull(field);
        } else {
            node.put(field, score);
        }
    }

    static ArrayNode strings(Collection<String> values) {
        ArrayNode array = NODES.arrayNode();
        values.forEach(array::add);
        return array;
    }

    static String name(Severity s) {
        return s.name().toLowerCase(Locale.ROOT);
    }
}
