package io.github.ronkatz72.fixfirst.model;

/**
 * The path of a file as a person would write it, so that the paths of different scanners and
 * of different runs can be compared.
 *
 * <p>Scanners name the same file in different ways: {@code pom.xml} (Trivy), {@code /pom.xml}
 * (Grype, for the scanned directory) and {@code file:///builds/example/pom.xml} (OSV-Scanner).
 * This keeps forward slashes, and drops a {@code file://} prefix and any leading {@code ./} or
 * {@code /}. What to make of one path ending in the other is for the caller: duplicate merging
 * accepts it, while the comparison with a baseline does not, as a package added to
 * {@code module/pom.xml} is new even when the root {@code pom.xml} already had it.
 */
public final class ManifestPath {

    private static final String FILE_SCHEME = "file://";

    private ManifestPath() {
    }

    public static String normalize(String uri) {
        String p = uri.replace('\\', '/');
        if (p.regionMatches(true, 0, FILE_SCHEME, 0, FILE_SCHEME.length())) {
            p = p.substring(FILE_SCHEME.length());
        }
        while (p.startsWith("./") || p.startsWith("/")) {
            p = p.substring(p.startsWith("/") ? 1 : 2);
        }
        return p;
    }
}
