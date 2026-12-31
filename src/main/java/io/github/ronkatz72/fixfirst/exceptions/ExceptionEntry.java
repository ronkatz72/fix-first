package io.github.ronkatz72.fixfirst.exceptions;

import java.time.LocalDate;
import java.util.Objects;

/**
 * One decision of the team: this finding is accepted until a date, for a reason, approved by a
 * person. How it finds its finding is given by up to three groups of fields, and every field that
 * is given must match:
 * <ul>
 *   <li>{@code fingerprint}: the {@code fixFirst/v2} value from the report;</li>
 *   <li>{@code cve} and {@code pkg} (and optionally {@code version}): a dependency finding;
 *       {@code pkg} may be {@code "*"} for the CVE in any package;</li>
 *   <li>{@code rule} and {@code path}: every finding of one rule in one file.</li>
 * </ul>
 *
 * @param fingerprint the {@code fixFirst/v2} fingerprint, or null
 * @param cve         the CVE, in upper case, or null
 * @param pkg         the package name as the scanner gives it, or {@code "*"}, or null
 * @param version     the package version, or null
 * @param rule        the scanner's rule id, or null
 * @param path        the file, as {@link io.github.ronkatz72.fixfirst.model.ManifestPath} writes it, or null
 * @param reason      why the finding is accepted
 * @param approvedBy  who approved it: a name in a file, not an authentication
 * @param expires     the last day on which the exception applies
 * @param ticket      free text, such as a ticket id, or null
 */
public record ExceptionEntry(
        String fingerprint,
        String cve,
        String pkg,
        String version,
        String rule,
        String path,
        String reason,
        String approvedBy,
        LocalDate expires,
        String ticket) {

    /** The package that matches a CVE in every package. */
    public static final String ANY_PACKAGE = "*";

    public ExceptionEntry {
        Objects.requireNonNull(reason, "reason");
        Objects.requireNonNull(approvedBy, "approvedBy");
        Objects.requireNonNull(expires, "expires");
        boolean hasMatcher = fingerprint != null || cve != null || pkg != null || version != null
                || rule != null || path != null;
        if (!hasMatcher) {
            throw new IllegalArgumentException("an exception needs a way to find its finding");
        }
    }

    /** Whether the exception still applies on {@code today}: through the day it expires. */
    public boolean validOn(LocalDate today) {
        return !today.isAfter(expires);
    }

    /** A short description of how the entry finds its finding, for messages. */
    public String describe() {
        StringBuilder sb = new StringBuilder();
        append(sb, "fingerprint", fingerprint);
        append(sb, "cve", cve);
        append(sb, "package", pkg);
        append(sb, "version", version);
        append(sb, "rule", rule);
        append(sb, "path", path);
        return sb.toString();
    }

    private static void append(StringBuilder sb, String name, String value) {
        if (value != null) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(name).append(' ').append(value);
        }
    }
}
