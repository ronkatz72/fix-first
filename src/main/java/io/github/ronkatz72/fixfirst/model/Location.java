package io.github.ronkatz72.fixfirst.model;

import java.util.Objects;

/**
 * Where a finding was reported. {@code startLine} is 0 when the scanner did not report a line,
 * which is common for dependency scanners that point at a manifest or lock file.
 */
public record Location(String uri, int startLine) {

    public static final Location UNKNOWN = new Location("", 0);

    public Location {
        uri = Objects.requireNonNullElse(uri, "");
        if (startLine < 0) {
            startLine = 0;
        }
    }

    @Override
    public String toString() {
        if (uri.isEmpty()) {
            return "(unknown location)";
        }
        return startLine > 0 ? uri + ":" + startLine : uri;
    }
}
