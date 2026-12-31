package io.github.ronkatz72.fixfirst.report;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.owasp.OwaspTop10;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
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
 *   <li>Each result has a {@code fixFirst/v2} fingerprint, so a finding keeps its identity
 *       from one run to the next even when it moves to another tool or line (see
 *       {@link Fingerprint#v2}).</li>
 *   <li>The message is the scanner's, followed by why fix-first ranked it as it did and which
 *       tools reported it. All ranking data is also in the result's {@code properties}, in the
 *       same layout as the JSON report's findings.</li>
 * </ul>
 */
public final class SarifReport implements ReportFormat {

    /** The tool name fix-first writes into its SARIF, and recognizes its own reports by. */
    public static final String TOOL_NAME = "fix-first";

    static final String SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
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

        List<String> ruleIds = ruleIds(shown);
        Map<String, List<RankedFinding>> byRule = new LinkedHashMap<>();
        for (int i = 0; i < shown.size(); i++) {
            byRule.computeIfAbsent(ruleIds.get(i), k -> new ArrayList<>()).add(shown.get(i));
        }
        Map<String, Integer> ruleIndex = new LinkedHashMap<>();
        ArrayNode rules = NODES.arrayNode();
        byRule.forEach((ruleId, members) -> {
            ruleIndex.put(ruleId, rules.size());
            rules.add(rule(ruleId, members));
        });
        ArrayNode results = NODES.arrayNode();
        Map<Finding, String> v2 = JsonReport.fingerprintsV2(ranked);
        for (int i = 0; i < shown.size(); i++) {
            String ruleId = ruleIds.get(i);
            results.add(result(shown.get(i), ruleId, ruleIndex.get(ruleId), v2, context.exceptions()));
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
        // What each scanner run said about itself, as in the JSON report. Not in SARIF's own
        // invocations: those describe the run of fix-first, not the scanner's.
        properties.set("coverage", full.get("coverage"));
        // The hashes of the inputs, as in the JSON report.
        properties.set("inputs", full.get("inputs"));
        if (full.has("exceptions")) {
            properties.set("exceptions", full.get("exceptions"));
        }
        // In the properties, like the summary: SARIF's own places for these values do not fit.
        // automationDetails.id is how code scanning tells uploads apart, and an id here would
        // replace the category the upload step sets. versionControlProvenance needs a repository
        // address, and an invocation describes the run of fix-first, not the scan it ranks.
        if (full.has("run")) {
            properties.set("run", full.get("run"));
        }
        return root;
    }

    /**
     * The SARIF rule id of each result, in the order of {@code shown}. Code scanning reads the
     * help text and the severity from the rule, so a rule must not mix results that need
     * different ones:
     * <ul>
     *   <li>When more than one scanner uses the same rule id (Trivy and OSV-Scanner both use the
     *       CVE), each gets its own rule, {@code osv-scanner/CVE-2023-34062}, with whitespace in
     *       the scanner's name written as a dash, so the help names
     *       the scanner that found the alert. Which scanner comes first does not matter.</li>
     *   <li>When the results of one scanner's rule end up with different priorities, the rule is
     *       split again by priority, {@code sqli/high}.</li>
     * </ul>
     */
    private static List<String> ruleIds(List<RankedFinding> shown) {
        Map<String, Set<String>> scanners = new HashMap<>();
        for (RankedFinding r : shown) {
            scanners.computeIfAbsent(scannerRuleId(r), k -> new HashSet<>()).add(r.finding().tool());
        }
        List<String> perScanner = new ArrayList<>();
        Map<String, Set<Severity>> priorities = new HashMap<>();
        for (RankedFinding r : shown) {
            String id = scannerRuleId(r);
            if (scanners.get(id).size() > 1) {
                id = scannerPart(r.finding().tool()) + "/" + id;
            }
            perScanner.add(id);
            priorities.computeIfAbsent(id, k -> new HashSet<>()).add(r.priority());
        }
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < shown.size(); i++) {
            String id = perScanner.get(i);
            ids.add(priorities.get(id).size() > 1 ? id + "/" + JsonReport.name(shown.get(i).priority()) : id);
        }
        return ids;
    }

    /** The scanner's name as part of a rule id: a name like "Semgrep OSS" has no whitespace in an id. */
    private static String scannerPart(String tool) {
        return tool.strip().replaceAll("\\s+", "-");
    }

    private static String scannerRuleId(RankedFinding r) {
        return r.finding().ruleId().isEmpty() ? "unknown" : r.finding().ruleId();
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

    private static ObjectNode result(RankedFinding r, String ruleId, int ruleIndex, Map<Finding, String> v2,
                                     Exceptions exceptions) {
        Finding f = r.finding();
        ObjectNode result = NODES.objectNode();
        result.put("ruleId", ruleId);
        result.put("ruleIndex", ruleIndex);
        result.put("level", level(r.priority()));
        Exceptions.Applied exception = exceptions.of(f);
        String text = message(r);
        if (exception != null && exception.expired()) {
            // Not suppressed: the finding counts again, and the alert says why it came back.
            text += " An exception for it expired on " + exception.entry().expires() + ".";
        }
        result.putObject("message").put("text", text);
        uri(f.location().uri()).ifPresent(uri -> {
            ObjectNode physical = result.putArray("locations").addObject().putObject("physicalLocation");
            physical.putObject("artifactLocation").put("uri", uri);
            if (f.location().startLine() > 0) {
                physical.putObject("region").put("startLine", f.location().startLine());
            }
        });
        // Code scanning keeps each alert's history by this value. v2 does not change when a line
        // is added above a code finding, so the alert, and any decision recorded on it, stays.
        // One key only: the alert's identity should not depend on how keys are combined.
        result.putObject("partialFingerprints").put(Fingerprint.V2, v2.get(f));
        if (f.suppressed()) {
            ObjectNode suppression = result.putArray("suppressions").addObject();
            suppression.put("kind", "external");
            suppression.put("status", "accepted");
            suppression.put("justification", "Suppressed by " + f.tool());
        }
        if (exception != null && exception.accepts()) {
            // Code scanning shows a result with a suppression as closed. That is what an
            // accepted finding is, and the justification keeps who accepted it and until when.
            ObjectNode suppression = result.withArray("suppressions").addObject();
            suppression.put("kind", "external");
            suppression.put("status", "accepted");
            suppression.put("justification", "Accepted by " + exception.entry().approvedBy() + " until "
                    + exception.entry().expires() + ": " + exception.entry().reason());
        }
        ObjectNode properties = JsonReport.finding(r, v2);
        JsonReport.putException(properties, exceptions, r);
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
}
