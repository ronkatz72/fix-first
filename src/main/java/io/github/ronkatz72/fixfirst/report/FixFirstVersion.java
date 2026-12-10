package io.github.ronkatz72.fixfirst.report;

import java.util.Objects;

/** The version of fix-first, from the jar manifest. Empty when run from classes, as in tests. */
final class FixFirstVersion {

    private FixFirstVersion() {
    }

    static String get() {
        return Objects.requireNonNullElse(FixFirstVersion.class.getPackage().getImplementationVersion(), "");
    }
}
