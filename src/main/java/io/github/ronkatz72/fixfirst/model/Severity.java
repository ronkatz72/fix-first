package io.github.ronkatz72.fixfirst.model;

import java.util.Locale;

/**
 * Normalized severity of a finding, independent of the scanner that produced it.
 *
 * <p>Scanners express severity in different ways. SARIF itself only has a coarse
 * {@code level} (error / warning / note / none). Many security tools additionally put a
 * numeric {@code security-severity} score (0.0 - 10.0, CVSS-like) in the rule properties,
 * which is the convention GitHub code scanning uses. When that score is present it wins,
 * because it carries more information than the level.
 */
public enum Severity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFO;

    /**
     * Maps a numeric security-severity score using the same thresholds as GitHub code scanning.
     */
    public static Severity fromScore(double score) {
        if (score >= 9.0) {
            return CRITICAL;
        }
        if (score >= 7.0) {
            return HIGH;
        }
        if (score >= 4.0) {
            return MEDIUM;
        }
        if (score >= 0.1) {
            return LOW;
        }
        return INFO;
    }

    /**
     * Maps a SARIF {@code level} value. Unknown or missing values fall back to the SARIF
     * default level, which is {@code warning}.
     */
    public static Severity fromSarifLevel(String level) {
        if (level == null) {
            return MEDIUM;
        }
        return switch (level.toLowerCase(Locale.ROOT)) {
            case "error" -> HIGH;
            case "note" -> LOW;
            case "none" -> INFO;
            default -> MEDIUM;
        };
    }
}
