package io.github.ronkatz72.fixfirst.exceptions;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import io.github.ronkatz72.fixfirst.model.ManifestPath;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The file given with --exceptions (#96): a JSON object with one key, {@code exceptions}, whose
 * value is a list of entries.
 *
 * <pre>{@code
 * {
 *   "exceptions": [
 *     {
 *       "cve": "CVE-2021-44228",
 *       "package": "org.apache.logging.log4j:log4j-core",
 *       "reason": "Not reachable, the lookup is disabled in the production configuration.",
 *       "approvedBy": "A. Name",
 *       "expires": "2027-03-31",
 *       "ticket": "SEC-123"
 *     }
 *   ]
 * }
 * }</pre>
 *
 * <p>The file decides what is accepted, so it is read strictly. An unknown key is an error, so
 * that a misspelled {@code expires} cannot make an exception that never ends. Every value is a
 * string, so that a version written as {@code 1.10} stays {@code 1.10} and a date is not read as
 * anything but the text {@code yyyy-mm-dd}. A key given twice is an error. Any entry that cannot
 * be used rejects the whole file, and the message names every such entry, up to a limit: leaving
 * one out would make its finding active again without a word.
 */
public final class ExceptionsFile {

    /** An exceptions file is small. */
    public static final long MAX_BYTES = 1024 * 1024;

    /** More entries than a team can review. */
    public static final int MAX_ENTRIES = 5000;

    /** The longest text of a reason, an approver or a ticket. */
    public static final int MAX_TEXT_LENGTH = 1000;

    private static final int MAX_NESTING_DEPTH = 8;
    private static final int MAX_PROBLEMS_SHOWN = 10;

    private static final Set<String> KEYS = Set.of("fingerprint", "cve", "package", "version", "rule", "path",
            "reason", "approvedBy", "expires", "ticket");
    private static final Pattern FINGERPRINT = Pattern.compile("[0-9a-f]{64}");
    private static final Pattern CVE = Pattern.compile("CVE-\\d{4}-\\d{4,}");
    private static final Pattern DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");

    private final List<ExceptionEntry> entries;
    private final String sha256;

    private ExceptionsFile(List<ExceptionEntry> entries, String sha256) {
        this.entries = List.copyOf(entries);
        this.sha256 = sha256;
    }

    /** The entries, in the order of the file. */
    public List<ExceptionEntry> entries() {
        return entries;
    }

    /** The SHA-256 of the bytes of the file, as they are on disk, in lower case hexadecimal. */
    public String sha256() {
        return sha256;
    }

    public static ExceptionsFile load(Path file) throws ExceptionsLoadException {
        byte[] bytes;
        try {
            if (!Files.isRegularFile(file)) {
                throw new ExceptionsLoadException("Exceptions file is not a regular file: " + file);
            }
            long size = Files.size(file);
            if (size > MAX_BYTES) {
                throw new ExceptionsLoadException(
                        "Exceptions file too large (" + size + " bytes, limit " + MAX_BYTES + "): " + file);
            }
            bytes = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new ExceptionsLoadException("Cannot read " + file + ": " + e.getMessage(), e);
        }
        JsonNode root;
        try {
            root = mapper().readTree(bytes);
        } catch (StreamConstraintsException e) {
            throw new ExceptionsLoadException(file + " is over a limit of the parser: " + e.getOriginalMessage(), e);
        } catch (JacksonException e) {
            throw new ExceptionsLoadException(file + " is not valid JSON: " + e.getOriginalMessage(), e);
        } catch (IOException e) {
            throw new ExceptionsLoadException("Cannot read " + file + ": " + e.getMessage(), e);
        }
        if (root == null || !root.isObject()) {
            throw new ExceptionsLoadException(file + " must be a JSON object with an \"exceptions\" list");
        }
        for (Iterator<String> names = root.fieldNames(); names.hasNext(); ) {
            String name = names.next();
            if (!name.equals("exceptions")) {
                throw new ExceptionsLoadException(file + " has an unknown key \"" + clip(name)
                        + "\" at the top; the only key is \"exceptions\"");
            }
        }
        JsonNode list = root.get("exceptions");
        if (list == null || !list.isArray()) {
            throw new ExceptionsLoadException(file + " must have an \"exceptions\" list");
        }
        if (list.size() > MAX_ENTRIES) {
            throw new ExceptionsLoadException(file + " has " + list.size() + " exceptions, more than the limit of "
                    + MAX_ENTRIES);
        }
        List<ExceptionEntry> entries = new ArrayList<>();
        List<String> problems = new ArrayList<>();
        int index = 0;
        for (JsonNode node : list) {
            index++;
            try {
                entries.add(entry(node));
            } catch (IllegalArgumentException e) {
                problems.add("exception " + index + ": " + e.getMessage());
            }
        }
        if (!problems.isEmpty()) {
            String shown = String.join("; ", problems.subList(0, Math.min(problems.size(), MAX_PROBLEMS_SHOWN)));
            int more = problems.size() - MAX_PROBLEMS_SHOWN;
            throw new ExceptionsLoadException(file + " cannot be used: " + shown
                    + (more > 0 ? "; and " + more + " more" : ""));
        }
        return new ExceptionsFile(entries, sha256(bytes));
    }

    private static ExceptionEntry entry(JsonNode node) {
        if (!node.isObject()) {
            throw new IllegalArgumentException("is not an object");
        }
        for (Iterator<String> names = node.fieldNames(); names.hasNext(); ) {
            String name = names.next();
            if (!KEYS.contains(name)) {
                throw new IllegalArgumentException("has an unknown key \"" + clip(name) + "\"");
            }
        }
        String fingerprint = text(node, "fingerprint");
        String cve = text(node, "cve");
        String pkg = text(node, "package");
        String version = text(node, "version");
        String rule = text(node, "rule");
        String path = text(node, "path");
        String reason = required(node, "reason");
        String approvedBy = required(node, "approvedBy");
        String expiresText = required(node, "expires");
        String ticket = text(node, "ticket");

        if (fingerprint != null && !FINGERPRINT.matcher(fingerprint).matches()) {
            throw new IllegalArgumentException("\"fingerprint\" must be 64 lower case hexadecimal characters");
        }
        if (cve != null) {
            cve = cve.toUpperCase(Locale.ROOT);
            if (!CVE.matcher(cve).matches()) {
                throw new IllegalArgumentException("\"cve\" must look like CVE-2021-44228, was: " + clip(cve));
            }
        }
        if (cve != null && pkg == null) {
            throw new IllegalArgumentException("a \"cve\" needs a \"package\"; write \"package\": \""
                    + ExceptionEntry.ANY_PACKAGE + "\" to accept it in every package");
        }
        if (pkg != null && cve == null) {
            throw new IllegalArgumentException("a \"package\" needs a \"cve\"");
        }
        if (version != null && (pkg == null || ExceptionEntry.ANY_PACKAGE.equals(pkg))) {
            throw new IllegalArgumentException("a \"version\" needs the \"package\" it belongs to");
        }
        if ((rule == null) != (path == null)) {
            throw new IllegalArgumentException("\"rule\" and \"path\" go together");
        }
        if (path != null) {
            path = ManifestPath.normalize(path);
            if (path.isEmpty()) {
                throw new IllegalArgumentException("\"path\" is empty");
            }
        }
        if (fingerprint == null && cve == null && rule == null) {
            throw new IllegalArgumentException("needs a way to find its finding: \"fingerprint\", "
                    + "\"cve\" with \"package\", or \"rule\" with \"path\"");
        }
        LocalDate expires;
        try {
            if (!DATE.matcher(expiresText).matches()) {
                throw new DateTimeParseException("shape", expiresText, 0);
            }
            expires = LocalDate.parse(expiresText);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("\"expires\" must be a date such as 2027-03-31, was: "
                    + clip(expiresText));
        }
        return new ExceptionEntry(fingerprint, cve, pkg, version, rule, path, reason, approvedBy, expires, ticket);
    }

    /** The text of a key, or null when it is absent. Anything but a non-blank string is an error. */
    private static String text(JsonNode node, String key) {
        JsonNode value = node.get(key);
        if (value == null) {
            return null;
        }
        if (!value.isTextual()) {
            throw new IllegalArgumentException("\"" + key + "\" must be a string, in quotes");
        }
        String text = value.textValue().strip();
        if (text.isEmpty() || isBlank(text)) {
            throw new IllegalArgumentException("\"" + key + "\" is empty");
        }
        if (text.length() > MAX_TEXT_LENGTH) {
            throw new IllegalArgumentException("\"" + key + "\" is longer than " + MAX_TEXT_LENGTH + " characters");
        }
        return text;
    }

    /**
     * True when nothing of the text can be seen: only white space, no-break spaces and invisible
     * characters (control, zero width, blank fillers, tags and direction marks). A reason made of
     * them would read as a reason and say nothing. The exceptions editor (tools/exceptions-editor)
     * has the same lists, and the files of src/test/resources/exceptions-corpus are read by both.
     */
    static boolean isBlank(String text) {
        return text.codePoints().allMatch(cp -> isSpace(cp) || isInvisible(cp));
    }

    private static boolean isSpace(int cp) {
        return cp >= 0x09 && cp <= 0x0d || cp >= 0x1c && cp <= 0x20 || cp == 0xa0 || cp == 0x1680
                || cp >= 0x2000 && cp <= 0x200a || cp == 0x2028 || cp == 0x2029 || cp == 0x202f
                || cp == 0x205f || cp == 0x3000;
    }

    private static boolean isInvisible(int cp) {
        return cp <= 0x08 || cp == 0x0b || cp == 0x0c || cp >= 0x0e && cp <= 0x1f || cp >= 0x7f && cp <= 0x9f
                || cp == 0xad || cp == 0x61c || cp == 0x115f || cp == 0x1160 || cp == 0x180e
                || cp >= 0x200b && cp <= 0x200f || cp >= 0x2028 && cp <= 0x202e || cp >= 0x2060 && cp <= 0x206f
                || cp == 0x2800 || cp == 0x3164 || cp == 0xfeff || cp == 0xffa0 || cp >= 0xfff9 && cp <= 0xfffb
                || cp >= 0xe0000 && cp <= 0xe007f;
    }

    private static String required(JsonNode node, String key) {
        String value = text(node, key);
        if (value == null) {
            throw new IllegalArgumentException("has no \"" + key + "\"");
        }
        return value;
    }

    /** A name or value from the file, shortened and without control characters, for a message. */
    private static String clip(String value) {
        String clean = value.replaceAll("\\p{Cntrl}", "?");
        return clean.length() <= 60 ? clean : clean.substring(0, 60) + "...";
    }

    private static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java platform", e);
        }
    }

    private static ObjectMapper mapper() {
        JsonFactory factory = JsonFactory.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(MAX_NESTING_DEPTH)
                        .maxDocumentLength(MAX_BYTES)
                        .build())
                .build();
        return JsonMapper.builder(factory)
                .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .build();
    }
}
