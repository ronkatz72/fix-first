package io.github.ronkatz72.fixfirst.model;

/**
 * What a scanner's SARIF run says about the run itself, apart from its findings. Scanners
 * differ in how much they say, and "no findings" means little from one that says nothing about
 * what it scanned, so every part is {@code null} when the run does not report it: null means
 * "not reported", never "none" or "failed".
 *
 * @param tool     the name of the scanner
 * @param results  how many results the run lists, or null when the run has no {@code results}
 *                 array (SARIF's way of saying the tool did not report results, as against an
 *                 empty array for a run that found nothing)
 * @param succeeded {@code executionSuccessful} of the run's invocations: false when any of them
 *                 says it did not succeed, true when every one says it did, otherwise null
 * @param errors   how many error notifications the invocations list, or null when they list no
 *                 notifications at all
 * @param warnings how many warning notifications (a notification without a level is a warning,
 *                 as in SARIF), or null like {@code errors}
 * @param artifacts how many files the run lists in {@code artifacts}, or null when it has none
 */
public record RunCoverage(String tool, Integer results, Boolean succeeded, Integer errors,
                          Integer warnings, Integer artifacts) {

    public RunCoverage {
        java.util.Objects.requireNonNull(tool, "tool");
        requireNotNegative(results, "results");
        requireNotNegative(errors, "errors");
        requireNotNegative(warnings, "warnings");
        requireNotNegative(artifacts, "artifacts");
        if ((errors == null) != (warnings == null)) {
            throw new IllegalArgumentException("errors and warnings are both reported or both not");
        }
    }

    /** True when the run says its execution did not succeed, or lists error notifications. */
    public boolean reportsProblem() {
        return Boolean.FALSE.equals(succeeded) || (errors != null && errors > 0);
    }

    private static void requireNotNegative(Integer value, String name) {
        if (value != null && value < 0) {
            throw new IllegalArgumentException(name + " must not be negative, was " + value);
        }
    }
}
