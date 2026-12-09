package io.github.ronkatz72.fixfirst.intel;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * CVE id validation and normalization for data files. Ids are compared in upper case,
 * "CVE-2021-44228".
 */
final class Cves {

    /** CVE ids have a 4-digit year and a sequence number of 4 or more digits. */
    private static final Pattern CVE_ID = Pattern.compile("CVE-\\d{4}-\\d{4,9}");

    private Cves() {
    }

    /**
     * Returns the id in upper case, or null if it is not a well-formed CVE id.
     */
    static String normalize(String raw) {
        if (raw == null) {
            return null;
        }
        String id = raw.strip().toUpperCase(Locale.ROOT);
        return CVE_ID.matcher(id).matches() ? id : null;
    }
}
