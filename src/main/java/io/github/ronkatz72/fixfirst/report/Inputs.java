package io.github.ronkatz72.fixfirst.report;

import java.util.List;
import java.util.regex.Pattern;

/**
 * The SHA-256 of the inputs a report was made from, so that a kept report can be checked against
 * the files it came from. Each hash is of the bytes that were read, as they are on disk: no line
 * ending conversion, and a compressed file is hashed compressed.
 *
 * @param sarif the scanner files, in the order they were given
 * @param kev   the hash of the KEV file, or null when none was given
 * @param epss  the hash of the EPSS file, or null when none was given
 * @param exceptions the hash of the exceptions file, or null when none was given
 */
public record Inputs(List<Sarif> sarif, String kev, String epss, String exceptions) {

    private static final Pattern HEX_64 = Pattern.compile("[0-9a-f]{64}");

    /**
     * One scanner file.
     *
     * @param name   the file name only, not the folder, so that a report does not carry a local
     *               path and is the same on any machine; null for input that is not a file
     * @param sha256 64 lower case hexadecimal characters
     */
    public record Sarif(String name, String sha256) {
        public Sarif {
            requireHash(sha256);
        }
    }

    public Inputs {
        sarif = List.copyOf(sarif);
        if (kev != null) {
            requireHash(kev);
        }
        if (epss != null) {
            requireHash(epss);
        }
        if (exceptions != null) {
            requireHash(exceptions);
        }
    }

    /** Inputs without an exceptions file. */
    public Inputs(List<Sarif> sarif, String kev, String epss) {
        this(sarif, kev, epss, null);
    }

    /** No inputs known: no scanner files and no data files. */
    public static Inputs none() {
        return new Inputs(List.of(), null, null, null);
    }

    private static void requireHash(String value) {
        if (value == null || !HEX_64.matcher(value).matches()) {
            throw new IllegalArgumentException("not a SHA-256 in lower case hexadecimal: " + value);
        }
    }
}
