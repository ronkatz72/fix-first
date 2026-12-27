package io.github.ronkatz72.fixfirst.model;

import java.util.Locale;
import java.util.Objects;

/**
 * What a scanner's SARIF run says about the run itself, apart from its findings. Scanners
 * differ in how much they write, and "no findings" means little from one that says nothing about
 * what it scanned, so every part is {@code null} when the run does not report it: null means
 * "not reported", never "none" or "failed".
 *
 * @param tool      the name of the scanner
 * @param results   how many results the run lists, or null when the run has no {@code results}
 *                  array (SARIF's way of saying the tool did not report results, as against an
 *                  empty array for a run that found nothing)
 * @param succeeded {@code executionSuccessful} of the run's invocations: false when any of them
 *                  says it did not succeed, true when every one says it did, otherwise null
 * @param errors    how many error notifications the invocations list, or null when they list no
 *                  notifications at all
 * @param warnings  how many warning notifications (a notification without a level is a warning,
 *                  as in SARIF), or null like {@code errors}
 * @param notes     how many notifications of level {@code note}, or null like {@code errors}
 * @param artifacts how many files the run lists in {@code artifacts}, or null when it has none
 */
public record RunCoverage(String tool, Integer results, Boolean succeeded, Integer errors,
                          Integer warnings, Integer notes, Integer artifacts) {

    /**
     * What the run says about whether it ran. It is the scanner's own statement and does not say
     * that the whole project was covered.
     */
    public enum Status {
        /** The run says its execution did not succeed, or lists an error notification. */
        FAILED,
        /** The run says its execution succeeded and lists no error notification. */
        COMPLETED,
        /** The run says nothing about its execution. */
        UNKNOWN;

        /** Lower case, as in the reports. */
        public String label() {
            return name().toLowerCase(Locale.ROOT);
        }
    }

    public RunCoverage {
        Objects.requireNonNull(tool, "tool");
        requireNotNegative(results, "results");
        requireNotNegative(errors, "errors");
        requireNotNegative(warnings, "warnings");
        requireNotNegative(notes, "notes");
        requireNotNegative(artifacts, "artifacts");
        boolean reported = errors != null;
        if (reported != (warnings != null) || reported != (notes != null)) {
            throw new IllegalArgumentException("errors, warnings and notes are all reported or all not");
        }
    }

    /**
     * Failed when the run says it did not succeed or lists an error, even if it also says it
     * succeeded; completed when it says it succeeded and lists no error; otherwise unknown, so
     * a run that lists no invocation is never taken for a success.
     */
    public Status status() {
        if (Boolean.FALSE.equals(succeeded) || (errors != null && errors > 0)) {
            return Status.FAILED;
        }
        return Boolean.TRUE.equals(succeeded) ? Status.COMPLETED : Status.UNKNOWN;
    }

    /** True when {@link #status()} is failed. */
    public boolean reportsProblem() {
        return status() == Status.FAILED;
    }

    private static void requireNotNegative(Integer value, String name) {
        if (value != null && value < 0) {
            throw new IllegalArgumentException(name + " must not be negative, was " + value);
        }
    }
}
