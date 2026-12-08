package io.github.ronkatz72.fixfirst.sarif;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.MissingNode;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalDouble;

/**
 * Reads SARIF 2.1.0 documents and turns every result into a normalized {@link Finding}.
 *
 * <p>The parser works on the JSON tree instead of binding to a full SARIF object model.
 * SARIF is large and scanners only use parts of it, often in slightly different ways,
 * so reading defensively and falling back to sensible defaults is more robust than strict
 * binding.
 *
 * <p>Input files come from scanners and CI pipelines and are treated as untrusted:
 * file size and JSON nesting depth are capped, and malformed input fails with a clear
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
                        .build())
                .build();
        this.mapper = JsonMapper.builder(factory).build();
    }

    public List<Finding> parse(Path file) throws SarifParseException {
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
                return parse(in, file.toString());
            }
        } catch (IOException e) {
            throw new SarifParseException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    public List<Finding> parse(InputStream in, String sourceName) throws SarifParseException {
        JsonNode root;
        try {
            root = mapper.readTree(in);
        } catch (JacksonException e) {
            throw new SarifParseException(sourceName + " is not valid JSON: " + e.getOriginalMessage(), e);
        } catch (IOException e) {
            throw new SarifParseException("Cannot read " + sourceName + ": " + e.getMessage(), e);
        }

        if (root == null || !root.isObject()) {
            throw new SarifParseException(sourceName + " is not a SARIF document (expected a JSON object)");
        }
        JsonNode runs = root.get("runs");
        if (runs == null || !runs.isArray()) {
            throw new SarifParseException(sourceName + " is not a SARIF document (missing \"runs\" array)");
        }

        List<Finding> findings = new ArrayList<>();
        for (JsonNode run : runs) {
            parseRun(run, findings);
        }
        return findings;
    }

    private void parseRun(JsonNode run, List<Finding> out) {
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

        OptionalDouble score = securitySeverity(result.path("properties"));
        if (score.isEmpty()) {
            score = securitySeverity(rule.path("properties"));
        }

        Severity severity;
        if (score.isPresent()) {
            severity = Severity.fromScore(score.getAsDouble());
        } else {
            String level = text(result.path("level"), null);
            if (level == null) {
                level = text(rule.path("defaultConfiguration").path("level"), null);
            }
            severity = Severity.fromSarifLevel(level);
        }

        List<String> texts = new ArrayList<>();
        texts.add(ruleId);
        texts.add(message);
        texts.add(text(rule.path("name"), null));
        texts.add(text(rule.path("shortDescription").path("text"), null));
        rule.path("properties").path("tags").forEach(tag -> texts.add(text(tag, null)));
        result.path("properties").path("tags").forEach(tag -> texts.add(text(tag, null)));

        return new Finding(
                toolName,
                ruleId,
                severity,
                score,
                message,
                location(result),
                Identifiers.cwes(texts),
                Identifiers.cves(texts));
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
        String uri = text(physical.path("artifactLocation").path("uri"), "");
        int line = physical.path("region").path("startLine").asInt(0);
        return new Location(uri, line);
    }

    private static OptionalDouble securitySeverity(JsonNode properties) {
        JsonNode value = properties.path(SECURITY_SEVERITY);
        double parsed;
        if (value.isNumber()) {
            parsed = value.asDouble();
        } else if (value.isTextual()) {
            try {
                parsed = Double.parseDouble(value.asText().strip());
            } catch (NumberFormatException e) {
                // Not a number: treat as absent and fall back to the SARIF level.
                return OptionalDouble.empty();
            }
        } else {
            return OptionalDouble.empty();
        }
        // Scores are CVSS-like (0.0 - 10.0). Anything else, including NaN, is ignored.
        if (parsed >= 0.0 && parsed <= 10.0) {
            return OptionalDouble.of(parsed);
        }
        return OptionalDouble.empty();
    }

    private static String text(JsonNode node, String fallback) {
        if (node == null || !node.isTextual()) {
            return fallback;
        }
        String value = node.asText().strip();
        return value.isEmpty() ? fallback : value;
    }
}
