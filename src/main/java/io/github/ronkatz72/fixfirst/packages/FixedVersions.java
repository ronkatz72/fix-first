package io.github.ronkatz72.fixfirst.packages;

import io.github.ronkatz72.fixfirst.model.Finding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The versions that fix a dependency finding, as its scanner reports them.
 *
 * <p>Only two scanners say so. Trivy writes {@code Fixed Version: 2.15.0} in the message of
 * the result; Grype writes "Version 2.14.1 is affected with an available fix in versions 2.15.0"
 * in the description of the rule. OSV-Scanner and Checkmarx One give nothing, which is not the
 * same as a scanner that says there is no fix: the first is {@link Status#UNKNOWN}, the second
 * {@link Status#NONE_REPORTED}. Nothing is looked up and nothing is worked out: a version is
 * only ever what a scanner wrote.
 */
public final class FixedVersions {

    /** What a scanner said about a fix for one finding. */
    public enum Status {
        /** It named at least one version. */
        FIXED,
        /** It said that no fix is available (yet). */
        NONE_REPORTED,
        /** It said nothing about a fix, or this fix-first cannot read what it said. */
        UNKNOWN
    }

    /** What one finding says; {@code versions} is empty unless the status is {@link Status#FIXED}. */
    public record Fix(Status status, SortedSet<String> versions) {

        public Fix {
            versions = Collections.unmodifiableSortedSet(new TreeSet<>(versions));
        }

        static final Fix UNKNOWN = new Fix(Status.UNKNOWN, new TreeSet<>(VERSION_ORDER));
        static final Fix NONE = new Fix(Status.NONE_REPORTED, new TreeSet<>(VERSION_ORDER));
    }

    /** Trivy: "Fixed Version: 2.15.0" or, for several branches, "Fixed Version: 2.15.0, 2.12.2". */
    private static final Pattern TRIVY = Pattern.compile("(?m)^Fixed Version:[ \\t]*(.*)$");

    /** Grype: "... is affected with an available fix in versions 2.15.0, 2.12.2". */
    private static final Pattern GRYPE_FIXED = Pattern.compile("available fix in versions?\\s+(.+)$");

    /** Grype: "... is affected with no fixes reported yet". */
    private static final Pattern GRYPE_NONE = Pattern.compile("\\bno fix(?:es)? (?:reported|available)");

    /** A version as a scanner writes it: no spaces, a sane length, nothing that is not printable. */
    private static final Pattern VERSION = Pattern.compile("[\\p{Alnum}][\\p{Alnum}._+~:\\-]{0,63}");

    private static final int MAX_VERSIONS = 20;

    /**
     * Orders versions by their numbers, so that 1.9 comes before 1.10.0. It is for showing them
     * in a steady order; it does not say which is newer, which depends on the ecosystem.
     */
    static final Comparator<String> VERSION_ORDER = FixedVersions::compare;

    private FixedVersions() {
    }

    public static Fix of(Finding f) {
        String tool = f.tool().toLowerCase(Locale.ROOT);
        if (tool.contains("trivy")) {
            return trivy(f.message());
        }
        if (tool.contains("grype")) {
            return grype(f.ruleDescription());
        }
        return Fix.UNKNOWN;
    }

    static Fix trivy(String message) {
        // Without an "Installed Version" this is not the message of a dependency finding, and
        // without a "Fixed Version" line Trivy did not say: an empty one says there is none.
        Matcher m = TRIVY.matcher(message);
        if (!message.contains("Installed Version:") || !m.find()) {
            return Fix.UNKNOWN;
        }
        return fromList(m.group(1));
    }

    static Fix grype(String description) {
        if (description == null) {
            return Fix.UNKNOWN;
        }
        Matcher m = GRYPE_FIXED.matcher(description.strip());
        if (m.find()) {
            return fromList(m.group(1));
        }
        return GRYPE_NONE.matcher(description).find() ? Fix.NONE : Fix.UNKNOWN;
    }

    /** A comma separated list; empty means none, and text that is no version list means unknown. */
    private static Fix fromList(String list) {
        String stripped = list.strip().replaceAll("[.;]+$", "");
        if (stripped.isEmpty()) {
            return Fix.NONE;
        }
        List<String> parts = new ArrayList<>();
        for (String part : stripped.split("\\s*,\\s*")) {
            if (!VERSION.matcher(part).matches()) {
                return Fix.UNKNOWN;
            }
            parts.add(part);
        }
        if (parts.size() > MAX_VERSIONS) {
            return Fix.UNKNOWN;
        }
        TreeSet<String> versions = new TreeSet<>(VERSION_ORDER);
        versions.addAll(parts);
        return new Fix(Status.FIXED, versions);
    }

    /** Digit runs compare as numbers and everything else as text; a tie falls back to plain text. */
    private static int compare(String a, String b) {
        Matcher x = Pattern.compile("\\d+|\\D+").matcher(a);
        Matcher y = Pattern.compile("\\d+|\\D+").matcher(b);
        while (x.find() && y.find()) {
            String p = x.group();
            String q = y.group();
            int c;
            if (Character.isDigit(p.charAt(0)) && Character.isDigit(q.charAt(0))) {
                String pn = p.replaceFirst("^0+(?=.)", "");
                String qn = q.replaceFirst("^0+(?=.)", "");
                c = pn.length() != qn.length() ? Integer.compare(pn.length(), qn.length()) : pn.compareTo(qn);
            } else {
                c = p.compareTo(q);
            }
            if (c != 0) {
                return c;
            }
        }
        return a.compareTo(b);
    }
}
