package io.github.ronkatz72.fixfirst.intel;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.io.IOException;
import io.github.ronkatz72.fixfirst.model.HashingInputStream;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * The CISA Known Exploited Vulnerabilities catalog: CVEs with evidence of exploitation in the
 * wild.
 *
 * <p>Download: {@code https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}
 * (also mirrored at {@code https://github.com/cisagov/kev-data}).
 *
 * <p>The file is treated as untrusted input like any other: size and nesting are capped, and
 * entries without a well-formed CVE id are skipped rather than trusted.
 */
public final class KevCatalog {

    /** The real catalog is about 2 MB; anything far larger is not a KEV file. */
    public static final long DEFAULT_MAX_BYTES = 50L * 1024 * 1024;

    private static final KevCatalog EMPTY = new KevCatalog(Map.of(), "", 0, null);

    /**
     * One catalog entry.
     *
     * @param cve        the CVE id
     * @param dateAdded  when CISA added it, or null if missing
     * @param dueDate    remediation due date for US federal agencies, or null if missing
     * @param ransomware true when CISA lists known use in ransomware campaigns
     */
    public record Entry(String cve, LocalDate dateAdded, LocalDate dueDate, boolean ransomware) {
    }

    private final Map<String, Entry> entries;
    private final String version;
    private final int skipped;
    private final String sha256;

    private KevCatalog(Map<String, Entry> entries, String version, int skipped, String sha256) {
        this.entries = Map.copyOf(entries);
        this.version = version;
        this.skipped = skipped;
        this.sha256 = sha256;
    }

    /**
     * The SHA-256 of the file this catalog was read from, as it is on disk, in lower case
     * hexadecimal; null for a catalog that was not read from a file.
     */
    public String sha256() {
        return sha256;
    }

    /** A catalog with no entries, for runs without KEV data. */
    public static KevCatalog empty() {
        return EMPTY;
    }

    public static KevCatalog load(Path file) throws IntelLoadException {
        return load(file, DEFAULT_MAX_BYTES);
    }

    public static KevCatalog load(Path file, long maxBytes) throws IntelLoadException {
        JsonNode root;
        String sha256;
        try {
            if (!Files.isRegularFile(file)) {
                throw new IntelLoadException("Not a regular file: " + file);
            }
            long size = Files.size(file);
            if (size > maxBytes) {
                throw new IntelLoadException(
                        "KEV file too large (" + size + " bytes, limit " + maxBytes + "): " + file);
            }
            try (InputStream in = Files.newInputStream(file)) {
                // Hashed as it is read, so the hash is of the bytes the catalog is made from.
                HashingInputStream hashed = new HashingInputStream(in);
                root = mapper(maxBytes).readTree(hashed);
                sha256 = hashed.drainToHex(maxBytes);
                if (hashed.count() > maxBytes) {
                    throw new IntelLoadException("KEV file too large (more than " + maxBytes + " bytes): " + file);
                }
            }
        } catch (StreamConstraintsException e) {
            throw new IntelLoadException(file + " is over a limit of the parser: " + e.getOriginalMessage(), e);
        } catch (JacksonException e) {
            throw new IntelLoadException(file + " is not valid JSON: " + e.getOriginalMessage(), e);
        } catch (IOException e) {
            throw new IntelLoadException("Cannot read " + file + ": " + e.getMessage(), e);
        }

        JsonNode vulnerabilities = root == null ? null : root.get("vulnerabilities");
        if (vulnerabilities == null || !vulnerabilities.isArray()) {
            throw new IntelLoadException(file + " is not a KEV catalog (missing \"vulnerabilities\" array)");
        }

        Map<String, Entry> entries = new HashMap<>();
        int skipped = 0;
        for (JsonNode vulnerability : vulnerabilities) {
            String cve = Cves.normalize(vulnerability.path("cveID").asText(null));
            if (cve == null) {
                skipped++;
                continue;
            }
            entries.put(cve, new Entry(
                    cve,
                    date(vulnerability.path("dateAdded")),
                    date(vulnerability.path("dueDate")),
                    "Known".equalsIgnoreCase(vulnerability.path("knownRansomwareCampaignUse").asText(""))));
        }
        return new KevCatalog(entries, root.path("catalogVersion").asText(""), skipped, sha256);
    }

    public Optional<Entry> lookup(String cve) {
        String id = Cves.normalize(cve);
        return id == null ? Optional.empty() : Optional.ofNullable(entries.get(id));
    }

    public int size() {
        return entries.size();
    }

    /** The catalog's own version, for example "2026.12.08"; empty if absent. */
    public String version() {
        return version;
    }

    /** Entries that were ignored because they had no well-formed CVE id. */
    public int skipped() {
        return skipped;
    }

    private static LocalDate date(JsonNode node) {
        if (!node.isTextual()) {
            return null;
        }
        try {
            return LocalDate.parse(node.asText().strip());
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /**
     * The size limit is enforced while reading too, not only from the file's size before:
     * a file that grows after that check is still cut off.
     */
    static ObjectMapper mapper(long maxBytes) {
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(64)
                        .maxDocumentLength(maxBytes)
                        .build())
                .build();
        return JsonMapper.builder(factory).build();
    }
}
