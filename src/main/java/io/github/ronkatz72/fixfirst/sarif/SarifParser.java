package io.github.ronkatz72.fixfirst.sarif;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.MissingNode;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.HashingInputStream;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.RunCoverage;
import io.github.ronkatz72.fixfirst.model.Secrets;
import io.github.ronkatz72.fixfirst.model.Severity;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads SARIF 2.1.0 documents and turns every result into a normalized {@link Finding}.
 *
 * <p>The parser works on the JSON tree instead of binding to a full SARIF object model.
 * SARIF is large and scanners only use parts of it, often in slightly different ways,
 * so reading defensively and falling back to sensible defaults is more robust than strict
 * binding.
 *
 * <p>Input files come from scanners and CI pipelines and are treated as untrusted:
 * input size and JSON nesting depth are capped, and malformed input fails with a clear
 * {@link SarifParseException} rather than a stack trace.
 */
public final class SarifParser {

    /** Default maximum input size. Large monorepo scans rarely exceed a few tens of MB. */
    public static final long DEFAULT_MAX_BYTES = 200L * 1024 * 1024;

    private static final int MAX_NESTING_DEPTH = 200;
    private static final String SECURITY_SEVERITY = "security-severity";

    private final ObjectMapper mapper;
    private final long maxBytes;

    public SarifParser() {
        this(DEFAULT_MAX_BYTES);
    }

    public SarifParser(long maxBytes) {
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("maxBytes must be positive");
        }
        this.maxBytes = maxBytes;
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(MAX_NESTING_DEPTH)
                        // Enforced while reading, so the limit holds for any stream, and for
                        // a file that grows after its size was checked.
                        .maxDocumentLength(maxBytes)
                        .build())
                .build();
        this.mapper = JsonMapper.builder(factory).build();
    }

    /**
     * The findings of a file, the name of the tool of each of its runs, what each run says about
     * itself ({@code runs} has one entry for each name in {@code tools}, in the same order), and
     * the SHA-256 of the bytes that were read, in lower case hexadecimal.
     */
    public record Parsed(List<Finding> findings, List<String> tools, List<RunCoverage> runs, String sha256) {
        public Parsed {
            findings = List.copyOf(findings);
            tools = List.copyOf(tools);
            runs = List.copyOf(runs);
        }

        /** Without a hash. */
        public Parsed(List<Finding> findings, List<String> tools, List<RunCoverage> runs) {
            this(findings, tools, runs, null);
        }

        /** Without what the runs say about themselves, and without a hash. */
        public Parsed(List<Finding> findings, List<String> tools) {
            this(findings, tools, List.of(), null);
        }
    }

    public List<Finding> parse(Path file) throws SarifParseException {
        return parseFile(file).findings();
    }

    public List<Finding> parse(InputStream in, String sourceName) throws SarifParseException {
        return parseStream(in, sourceName).findings();
    }

    /** Like {@link #parse(Path)}, also naming the tool of each run. */
    public Parsed parseFile(Path file) throws SarifParseException {
        try {
            if (!Files.isRegularFile(file)) {
                throw new SarifParseException("Not a regular file: " + file);
            }
            long size = Files.size(file);
            if (size > maxBytes) {
                throw new SarifParseException(
                        "File too large (" + size + " bytes, limit " + maxBytes + "): " + file);
            }
            try (InputStream in = Files.newInputStream(file)) {
                return parseStream(in, file.toString());
            }
        } catch (IOException e) {
            throw new SarifParseException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    Parsed parseStream(InputStream in, String sourceName) throws SarifParseException {
        JsonNode root;
        // The hash is of the bytes given to the parser, not of a second read of the file.
        HashingInputStream hashed = new HashingInputStream(in);
        String sha256;
        try {
            root = mapper.readTree(hashed);
            // The parser can stop at the end of the document; what follows is part of the file.
            sha256 = hashed.drainToHex(maxBytes);
            if (hashed.count() > maxBytes) {
                throw new SarifParseException(
                        sourceName + " is too large (more than " + maxBytes + " bytes)");
            }
        } catch (StreamConstraintsException e) {
            throw new SarifParseException(sourceName + " is over a limit of the parser: " + e.getOriginalMessage(), e);
        } catch (JacksonException e) {
            throw new SarifParseException(sourceName + " is not valid JSON: " + e.getOriginalMessage(), e);
        } catch (IOException e) {
            throw new SarifParseException("Cannot read " + sourceName + ": " + e.getMessage(), e);
        }

        if (root == null || root.isMissingNode()) {
            throw new SarifParseException(sourceName + " is empty");
        }
        if (!root.isObject()) {
            throw new SarifParseException(sourceName + " is not a SARIF document (expected a JSON object)");
        }
        if (root.path("format").asText("").startsWith("fix-first/")) {
            throw new SarifParseException(sourceName + " is a fix-first JSON report, not scanner output in SARIF");
        }
        JsonNode runs = root.get("runs");
        if (runs == null || !runs.isArray()) {
            throw new SarifParseException(sourceName + " is not a SARIF document (missing \"runs\" array)");
        }

        // Fail rather than skip what cannot be read: a run or result dropped without a word
        // would make the report look cleaner than the scan was.
        List<Finding> findings = new ArrayList<>();
        List<String> tools = new ArrayList<>();
        List<RunCoverage> coverage = new ArrayList<>();
        for (int i = 0; i < runs.size(); i++) {
            JsonNode run = runs.get(i);
            String where = sourceName + ", run " + (i + 1);
            if (!run.isObject()) {
                throw new SarifParseException(where + " is not a JSON object");
            }
            JsonNode results = run.get("results");
            // Absent or null is valid SARIF: the tool did not run, or did not report results.
            if (results != null && !results.isNull()) {
                if (!results.isArray()) {
                    throw new SarifParseException(where + ": \"results\" is not an array");
                }
                for (int j = 0; j < results.size(); j++) {
                    if (!results.get(j).isObject()) {
                        throw new SarifParseException(where + ", result " + (j + 1) + " is not a JSON object");
                    }
                }
            }
            String tool = parseRun(run, findings);
            tools.add(tool);
            coverage.add(coverage(tool, run));
        }
        return new Parsed(findings, tools, coverage, sha256);
    }

    /**
     * What the run says about itself. Each part is null when the run does not say it: a scanner
     * that writes no {@code invocations}, as Trivy does, has not said whether it succeeded, and
     * that is not the same as a scan that went well.
     */
    static RunCoverage coverage(String tool, JsonNode run) {
        JsonNode results = run.path("results");
        Integer resultCount = results.isArray() ? results.size() : null;

        Boolean succeeded = null;
        Integer errors = null;
        Integer warnings = null;
        Integer notes = null;
        JsonNode invocations = run.path("invocations");
        if (invocations.isArray() && !invocations.isEmpty()) {
            int succeededCount = 0;
            boolean failed = false;
            int errorCount = 0;
            int warningCount = 0;
            int noteCount = 0;
            boolean notified = false;
            for (JsonNode invocation : invocations) {
                JsonNode ok = invocation.path("executionSuccessful");
                if (ok.isBoolean()) {
                    if (ok.booleanValue()) {
                        succeededCount++;
                    } else {
                        failed = true;
                    }
                }
                for (String key : new String[] {"toolExecutionNotifications", "toolConfigurationNotifications"}) {
                    JsonNode notifications = invocation.path(key);
                    if (!notifications.isArray()) {
                        continue;
                    }
                    notified = true;
                    for (JsonNode notification : notifications) {
                        // SARIF: a notification without a level is a warning.
                        String level = text(notification.path("level"), "warning");
                        if ("error".equalsIgnoreCase(level)) {
                            errorCount++;
                        } else if ("warning".equalsIgnoreCase(level)) {
                            warningCount++;
                        } else if ("note".equalsIgnoreCase(level)) {
                            noteCount++;
                        }
                    }
                }
            }
            if (failed) {
                succeeded = false;
            } else if (succeededCount == invocations.size()) {
                succeeded = true;
            }
            if (notified) {
                errors = errorCount;
                warnings = warningCount;
                notes = noteCount;
            }
        }

        JsonNode artifacts = run.path("artifacts");
        return new RunCoverage(tool, resultCount, succeeded, errors, warnings, notes,
                artifacts.isArray() ? artifacts.size() : null);
    }

    /** Adds the run's findings and returns its tool name. */
    private String parseRun(JsonNode run, List<Finding> out) {
        JsonNode driver = run.path("tool").path("driver");
        String toolName = text(driver.path("name"), "unknown");

        List<JsonNode> driverRules = new ArrayList<>();
        driver.path("rules").forEach(driverRules::add);

        Map<String, JsonNode> rulesById = new HashMap<>();
        driverRules.forEach(rule -> indexRule(rule, rulesById));
        for (JsonNode extension : run.path("tool").path("extensions")) {
            extension.path("rules").forEach(rule -> indexRule(rule, rulesById));
        }

        for (JsonNode result : run.path("results")) {
            out.add(toFinding(toolName, result, driverRules, rulesById));
        }
        return toolName;
    }

    private static Set<String> firstNonEmpty(Set<String> preferred, Set<String> fallback) {
        return preferred.isEmpty() ? fallback : preferred;
    }

    private static void indexRule(JsonNode rule, Map<String, JsonNode> rulesById) {
        String id = text(rule.path("id"), null);
        if (id != null) {
            rulesById.putIfAbsent(id, rule);
        }
    }

    private Finding toFinding(String toolName, JsonNode result,
                              List<JsonNode> driverRules, Map<String, JsonNode> rulesById) {
        JsonNode rule = findRule(result, driverRules, rulesById);

        String ruleId = text(result.path("ruleId"), null);
        if (ruleId == null) {
            ruleId = text(result.path("rule").path("id"), null);
        }
        if (ruleId == null) {
            ruleId = text(rule.path("id"), "unknown");
        }

        String message = text(result.path("message").path("text"), null);
        if (message == null) {
            message = text(rule.path("shortDescription").path("text"), "");
        }

        Double score = securitySeverity(result.path("properties"));
        if (score == null) {
            score = securitySeverity(rule.path("properties"));
        }

        List<String> tags = new ArrayList<>();
        rule.path("properties").path("tags").forEach(tag -> tags.add(text(tag, null)));
        result.path("properties").path("tags").forEach(tag -> tags.add(text(tag, null)));

        String level = text(result.path("level"), null);
        if (level == null) {
            level = text(rule.path("defaultConfiguration").path("level"), null);
        }

        // Order of trust: the scanner's numeric score, then its level. Only when the scanner
        // says nothing at all do we decide ourselves, and only for secrets, where the SARIF
        // default ("warning", i.e. medium) would badly understate the risk.
        Severity severity;
        if (score != null) {
            severity = Severity.fromScore(score);
        } else if (level != null) {
            severity = Severity.fromSarifLevel(level);
        } else if (Secrets.isSecretFinding(toolName, tags)) {
            severity = Secrets.severityFor(ruleId);
        } else {
            severity = Severity.fromSarifLevel(null);
        }

        // Identifiers come first from what names the finding: its tags, rule id and rule name.
        // Free text (the message and the rule's description) is read only when those name
        // none, because it often mentions other vulnerabilities: Trivy describes CVE-2021-45046
        // as an incomplete fix for CVE-2021-44228, and taking both would rank the finding by the
        // other CVE's KEV entry or EPSS score.
        List<String> names = new ArrayList<>(tags);
        names.add(ruleId);
        names.add(text(rule.path("name"), null));
        List<String> freeText = new ArrayList<>();
        freeText.add(message);
        freeText.add(text(rule.path("shortDescription").path("text"), null));

        return new Finding(
                toolName,
                ruleId,
                severity,
                score,
                message,
                location(result),
                firstNonEmpty(Identifiers.cwes(names), Identifiers.cwes(freeText)),
                firstNonEmpty(Identifiers.cves(names), Identifiers.cves(freeText)),
                isSuppressed(result),
                scannerFingerprint(result),
                ruleDescription(rule),
                aliases(message, rule, names));
    }

    /** An identifier of a vulnerability: a short prefix, a dash and the rest, as in PYSEC-2022-1. */
    private static final Pattern ADVISORY_ID = Pattern.compile("[A-Za-z][A-Za-z0-9]{1,9}-[A-Za-z0-9._-]{2,80}");

    /** OSV-Scanner's message: {@code ... (also known as 'GHSA-...', 'CVE-...')}. */
    private static final Pattern ALSO_KNOWN_AS = Pattern.compile("also known as ((?:'[^']{1,100}'(?:,\\s*)?)+)");

    private static final Pattern QUOTED = Pattern.compile("'([^']{1,100})'");

    /** Most aliases kept for a finding, and how much of a message is read for them. */
    static final int MAX_ALIASES = 32;
    private static final int MAX_ALIAS_TEXT = 4096;

    /**
     * Other identifiers that the scanner gives for the vulnerability: a GitHub advisory id in the
     * rule id, tags or rule name, the ids in the rule's {@code deprecatedIds} (SARIF's own field
     * for them, which OSV-Scanner fills) and the ones in OSV-Scanner's "also known as" in the
     * message. Only what the scanner says about this finding is read, never a free text that
     * merely mentions other vulnerabilities.
     */
    static Set<String> aliases(String message, JsonNode rule, List<String> names) {
        Set<String> found = new TreeSet<>();
        // Through addAlias like the others, so that the limit holds for them too.
        Identifiers.advisories(names).forEach(id -> addAlias(found, id));
        JsonNode deprecated = rule.path("deprecatedIds");
        if (deprecated.isArray()) {
            for (JsonNode id : deprecated) {
                addAlias(found, text(id, null));
            }
        }
        String head = message == null ? "" : message.substring(0, Math.min(message.length(), MAX_ALIAS_TEXT));
        Matcher also = ALSO_KNOWN_AS.matcher(head);
        if (also.find()) {
            Matcher quoted = QUOTED.matcher(also.group(1));
            while (quoted.find()) {
                addAlias(found, quoted.group(1));
            }
        }
        return found;
    }

    private static void addAlias(Set<String> found, String id) {
        if (id == null || found.size() >= MAX_ALIASES) {
            return;
        }
        String trimmed = id.strip();
        if (ADVISORY_ID.matcher(trimmed).matches()) {
            found.add(trimmed.toUpperCase(Locale.ROOT));
        }
    }

    /** Longest rule description kept. Longer ones are help texts, which nothing reads. */
    static final int MAX_RULE_DESCRIPTION = 512;

    /** The rule's {@code fullDescription}, or null when there is none or it is long. */
    static String ruleDescription(JsonNode rule) {
        String description = text(rule.path("fullDescription").path("text"), null);
        return description != null && description.length() <= MAX_RULE_DESCRIPTION ? description : null;
    }

    /** Longest scanner fingerprint value kept; longer ones are ignored as malformed. */
    static final int MAX_FINGERPRINT_LENGTH = 256;

    /**
     * The scanner's own identity for the result, when it is one that does not move with the
     * line number: CodeQL's (and GitHub's) {@code primaryLocationLineHash}, a hash of the line's
     * content, or else the SARIF {@code fingerprints} object, which the specification defines as
     * stable identities (Semgrep writes {@code matchBasedId/v1} there).
     *
     * <p>Other {@code partialFingerprints} are not used: scanners put what they like there, and
     * Gitleaks, for example, writes the commit, author and date, which are about the commit and
     * not the finding. Values that are not text or are implausibly long are ignored.
     */
    static String scannerFingerprint(JsonNode result) {
        String lineHash = text(result.path("partialFingerprints").path("primaryLocationLineHash"), null);
        if (lineHash != null && lineHash.length() <= MAX_FINGERPRINT_LENGTH) {
            return "primaryLocationLineHash=" + lineHash;
        }
        JsonNode full = result.path("fingerprints");
        if (full.isObject()) {
            List<String> entries = new ArrayList<>();
            full.properties().forEach(e -> {
                String value = text(e.getValue(), null);
                if (value != null && value.length() <= MAX_FINGERPRINT_LENGTH
                        && e.getKey().length() <= MAX_FINGERPRINT_LENGTH) {
                    entries.add(e.getKey() + "=" + value);
                }
            });
            if (!entries.isEmpty()) {
                Collections.sort(entries);
                return String.join(";", entries);
            }
        }
        return null;
    }

    /**
     * SARIF marks findings that were deliberately ignored (an inline "nosec" style comment, a
     * baseline, a skip annotation) with a {@code suppressions} array. A result is suppressed when
     * at least one suppression is accepted. A suppression without a status counts as accepted;
     * ones that are only "underReview" or were "rejected" do not hide the finding.
     */
    private static boolean isSuppressed(JsonNode result) {
        for (JsonNode suppression : result.path("suppressions")) {
            if ("accepted".equalsIgnoreCase(text(suppression.path("status"), "accepted"))) {
                return true;
            }
        }
        return false;
    }

    private static JsonNode findRule(JsonNode result, List<JsonNode> driverRules,
                                     Map<String, JsonNode> rulesById) {
        String id = text(result.path("ruleId"), null);
        if (id == null) {
            id = text(result.path("rule").path("id"), null);
        }
        if (id != null && rulesById.containsKey(id)) {
            return rulesById.get(id);
        }
        int index = result.path("ruleIndex").asInt(-1);
        if (index < 0) {
            index = result.path("rule").path("index").asInt(-1);
        }
        if (index >= 0 && index < driverRules.size()) {
            return driverRules.get(index);
        }
        return MissingNode.getInstance();
    }

    private static Location location(JsonNode result) {
        JsonNode physical = result.path("locations").path(0).path("physicalLocation");
        String uri = decodeUri(text(physical.path("artifactLocation").path("uri"), ""));
        int line = physical.path("region").path("startLine").asInt(0);
        return new Location(uri, line);
    }

    /**
     * SARIF locations are URIs, so some scanners percent-encode them (Checkov writes
     * {@code my%20module/main.tf}) or use a {@code file:} scheme. Turn both into a plain path.
     * Anything that does not parse as a URI is returned unchanged.
     */
    static String decodeUri(String raw) {
        if (raw.isEmpty()) {
            return raw;
        }
        try {
            URI uri = new URI(raw);
            String scheme = uri.getScheme();
            if (scheme != null && !"file".equalsIgnoreCase(scheme)) {
                return raw;
            }
            String path = uri.getPath();
            if (path == null || path.isEmpty()) {
                return raw;
            }
            // file://server/share/pom.xml is a file on another machine. getPath() alone would
            // give /share/pom.xml, and the same path on two hosts would look like one file, to
            // duplicate merging and to the baseline. The host stays, in the form of a network
            // path (//server/share/pom.xml). "localhost" is this machine, as in file:///path.
            String authority = uri.getAuthority();
            if (authority != null && !authority.isEmpty() && !"localhost".equalsIgnoreCase(authority)) {
                return "//" + authority + path;
            }
            return path;
        } catch (URISyntaxException e) {
            return raw;
        }
    }

    /**
     * Reads the {@code security-severity} property. Returns {@code null} when it is absent,
     * not a number, or outside 0.0 - 10.0, so that the caller falls back to the SARIF level.
     */
    private static Double securitySeverity(JsonNode properties) {
        JsonNode value = properties.path(SECURITY_SEVERITY);
        double parsed;
        if (value.isNumber()) {
            parsed = value.asDouble();
        } else if (value.isTextual()) {
            try {
                parsed = Double.parseDouble(value.asText().strip());
            } catch (NumberFormatException e) {
                return null;
            }
        } else {
            return null;
        }
        return Finding.isValidScore(parsed) ? parsed : null;
    }

    private static String text(JsonNode node, String fallback) {
        if (node == null || !node.isTextual()) {
            return fallback;
        }
        String value = node.asText().strip();
        return value.isEmpty() ? fallback : value;
    }
}
