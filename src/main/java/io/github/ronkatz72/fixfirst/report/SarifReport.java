package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.ronkatz72.fixfirst.dedupe.PackageRef;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.owasp.OwaspTop10;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import static io.github.ronkatz72.fixfirst.report.JsonReport.NODES;

/**
 * The ranked findings as one SARIF 2.1.0 file, for anything that reads SARIF, such as GitHub
 * code scanning: each issue once, with its priority as its severity.
 *
 * <ul>
 *   <li>{@code security-severity}, which GitHub uses to label an alert critical, high, medium
 *       or low, follows fix-first's priority. A finding raised to critical because it is in
 *       KEV is labelled critical, whatever its scanner said. The scanner's score is kept when it
 *       falls in the same band; otherwise the middle of the band is used.</li>
 *   <li>GitHub reads {@code security-severity} from the rule, not the result, so a rule whose
 *       findings ended up with different priorities is split into one rule per priority
 *       ({@code CVE-2021-44228/critical}).</li>
 *   <li>Each result has a {@code fixFirst/v1} fingerprint, so a finding keeps its identity
 *       from one run to the next even when it moves to another tool or line: for a dependency,
 *       the CVEs, package, version and manifest file name; otherwise the tool, rule, file and
 *       line.</li>
 *   <li>The message is the scanner's, followed by why fix-first ranked it as it did and which
 *       tools reported it. All ranking data is also in the result's {@code properties}, in the
 *       same layout as the JSON report's findings.</li>
 * </ul>
 */
public final class SarifReport implements ReportFormat {

    /** The tool name fix-first writes into its SARIF, and recognizes its own reports by. */
    public static final String TOOL_NAME = "fix-first";

    static final String SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    static final String FINGERPRINT = "fixFirst/v1";
    private static final String INFORMATION_URI = "https://github.com/ronkatz72/fix-first";

    /** Use {@link ReportFormat#named}. */
    SarifReport() {
    }

    @Override
    public void write(List<RankedFinding> ranked, ReportContext context, OutputStream out) throws IOException {
        JsonReport.writeTo(sarif(ranked, context), out);
    }

    static ObjectNode sarif(List<RankedFinding> ranked, ReportContext context) {
        return sarif(ranked, context, FixFirstVersion.get());
    }

    /** @param version fix-first's version for the driver; empty leaves it out */
    static ObjectNode sarif(List<RankedFinding> ranked, ReportContext context, String version) {
        List<RankedFinding> shown = ranked.stream()
                .filter(r -> context.includeSuppressed() || !r.finding().suppressed())
                .toList();

        // Rule ids: the scanner's, split by priority when its findings differ in priority.
        Map<String, Set<Severity>> priorities = new LinkedHashMap<>();
        for (RankedFinding r : shown) {
            priorities.computeIfAbsent(r.finding().ruleId(), k -> new LinkedHashSet<>()).add(r.priority());
        }
        // Every result of each rule: two scanners can use the same rule id (a CVE, say), and the
        // rule's tags must cover all its results, not just the first one's.
        Map<String, List<RankedFinding>> byRule = new LinkedHashMap<>();
        for (RankedFinding r : shown) {
            String ruleId = ruleId(r, priorities.get(r.finding().ruleId()).size() > 1);
            byRule.computeIfAbsent(ruleId, k -> new ArrayList<>()).add(r);
        }
        Map<String, Integer> ruleIndex = new LinkedHashMap<>();
        ArrayNode rules = NODES.arrayNode();
        byRule.forEach((ruleId, members) -> {
            ruleIndex.put(ruleId, rules.size());
            rules.add(rule(ruleId, members));
        });
        ArrayNode results = NODES.arrayNode();
        for (RankedFinding r : shown) {
            String ruleId = ruleId(r, priorities.get(r.finding().ruleId()).size() > 1);
            results.add(result(r, ruleId, ruleIndex.get(ruleId)));
        }

        ObjectNode root = NODES.objectNode();
        root.put("$schema", SCHEMA);
        root.put("version", "2.1.0");
        ObjectNode run = root.putArray("runs").addObject();
        ObjectNode driver = run.putObject("tool").putObject("driver");
        driver.put("name", TOOL_NAME);
        driver.put("informationUri", INFORMATION_URI);
        if (!version.isEmpty()) {
            driver.put("semanticVersion", version);
        }
        driver.set("rules", rules);
        run.set("results", results);

        ObjectNode properties = run.putObject("properties");
        properties.put("format", JsonReport.FORMAT);
        ObjectNode full = JsonReport.report(ranked, context);
        properties.set("summary", full.get("summary"));
        properties.set("intel", full.get("intel"));
        return root;
    }

    private static String ruleId(RankedFinding r, boolean split) {
        String id = r.finding().ruleId().isEmpty() ? "unknown" : r.finding().ruleId();
        return split ? id + "/" + JsonReport.name(r.priority()) : id;
    }

    /**
     * @param members the results that use this rule, in report order; the first gives the
     *                description, help and severity, and the tags cover all of them
     */
    private static ObjectNode rule(String id, List<RankedFinding> members) {
        RankedFinding r = members.get(0);
        Finding f = r.finding();
        ObjectNode rule = NODES.objectNode();
        rule.put("id", id);
        rule.putObject("shortDescription").put("text", f.ruleId().isEmpty() ? f.tool() : f.ruleId());
        // Shown as the alert's rule help, which is otherwise "No rule help available".
        rule.putObject("help").put("text", help(r));
        ObjectNode properties = rule.putObject("properties");
        securitySeverity(r).ifPresent(s -> properties.put("security-severity", s));
        ArrayNode tags = properties.putArray("tags");
        tags.add("security");
        Set<String> cwes = new TreeSet<>();
        Set<OwaspTop10.Category> categories = new TreeSet<>();
        for (RankedFinding m : members) {
            cwes.addAll(m.finding().cwes());
            categories.addAll(OwaspTop10.of(m));
        }
        for (String cwe : cwes) {
            // GitHub shows CWEs written this way, as CodeQL writes them.
            tags.add("external/cwe/cwe-" + cwe.substring(cwe.indexOf('-') + 1));
        }
        for (OwaspTop10.Category c : categories) {
            // Filterable in code scanning as tag:owasp/A05:2025.
            tags.add("owasp/" + c.code());
        }
        return rule;
    }

    private static ObjectNode result(RankedFinding r, String ruleId, int ruleIndex) {
        Finding f = r.finding();
        ObjectNode result = NODES.objectNode();
        result.put("ruleId", ruleId);
        result.put("ruleIndex", ruleIndex);
        result.put("level", level(r.priority()));
        result.putObject("message").put("text", message(r));
        uri(f.location().uri()).ifPresent(uri -> {
            ObjectNode physical = result.putArray("locations").addObject().putObject("physicalLocation");
            physical.putObject("artifactLocation").put("uri", uri);
            if (f.location().startLine() > 0) {
                physical.putObject("region").put("startLine", f.location().startLine());
            }
        });
        result.putObject("partialFingerprints").put(FINGERPRINT, fingerprint(f));
        if (f.suppressed()) {
            ObjectNode suppression = result.putArray("suppressions").addObject();
            suppression.put("kind", "external");
            suppression.put("status", "accepted");
            suppression.put("justification", "Suppressed by " + f.tool());
        }
        ObjectNode properties = JsonReport.finding(r);
        securitySeverity(r).ifPresent(s -> properties.put("security-severity", s));
        result.set("properties", properties);
        return result;
    }

    /** Where the rule comes from and how fix-first set the alert's severity. */
    static String help(RankedFinding r) {
        Finding f = r.finding();
        return "Rule " + (f.ruleId().isEmpty() ? "(none)" : f.ruleId()) + " of " + f.tool() + ", ranked by fix-first.\n\n"
                + "The severity is fix-first's priority, not the scanner's: a vulnerability known to be exploited"
                + " (in the CISA KEV catalog) is critical, and one with a high exploit probability (EPSS) is"
                + " raised one level. Each alert's message says why it has its severity.\n\n"
                + "How priority is decided: " + INFORMATION_URI + "#how-priority-is-decided";
    }

    /** The scanner's message, then why this priority and who reported it. */
    static String message(RankedFinding r) {
        Finding f = r.finding();
        StringBuilder text = new StringBuilder(f.message().isEmpty() ? f.ruleId() : f.message());
        text.append("\n\nfix-first: ").append(JsonReport.name(r.priority()));
        if (r.raised()) {
            text.append(" (raised from ").append(JsonReport.name(f.severity())).append(")");
        }
        text.append('.');
        for (String reason : r.reasons()) {
            text.append(' ').append(Character.toUpperCase(reason.charAt(0))).append(reason.substring(1)).append('.');
        }
        // Code scanning shows every alert as "detected by fix-first", so name the scanner.
        text.append(r.duplicates().isEmpty() ? " Found by " : " Reported by ")
                .append(String.join(", ", r.tools())).append('.');
        return text.toString();
    }

    /**
     * The score GitHub uses to label the alert: the scanner's when it is in the priority's
     * band, otherwise the middle of the band. None for info, which GitHub then shows by level.
     */
    static Optional<String> securitySeverity(RankedFinding r) {
        if (r.priority() == Severity.INFO) {
            return Optional.empty();
        }
        Double score = r.finding().securitySeverity();
        double value = score != null && Severity.fromScore(score) == r.priority() ? score : switch (r.priority()) {
            case CRITICAL -> 9.5;
            case HIGH -> 8.0;
            case MEDIUM -> 5.5;
            default -> 2.0;
        };
        return Optional.of(String.format(Locale.ROOT, "%.1f", value));
    }

    static String level(Severity priority) {
        return switch (priority) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            default -> "note";
        };
    }

    /**
     * A URI reference for the path the scanner reported, with characters that are not allowed
     * in a URI percent-encoded. Empty when there is no path or it cannot be expressed.
     */
    static Optional<String> uri(String path) {
        if (path == null || path.isEmpty()) {
            return Optional.empty();
        }
        String p = path.replace('\\', '/');
        if (p.matches("[A-Za-z]:/.*")) {
            // A Windows absolute path: as a relative reference, "C:" would read as a scheme.
            p = "/" + p;
        }
        try {
            return Optional.of(new URI(p.startsWith("//") ? "file" : null, null, p, null).toASCIIString());
        } catch (URISyntaxException e) {
            return Optional.empty();
        }
    }

    /** A stable identity for the finding across runs, independent of its rank. */
    static String fingerprint(Finding f) {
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
