package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.RunCoverage;

import java.util.ArrayList;
import java.util.List;

/**
 * Words for what a scanner run says about itself, shared by the text and Markdown reports.
 * Whatever the run does not say is written as not reported: an empty result from a scanner that
 * says nothing about what it scanned is not evidence that anything was scanned.
 */
final class CoverageLines {

    private CoverageLines() {
    }

    /** The parts after the scanner's name, for example {@code 0 results, success not reported}. */
    static String describe(RunCoverage run) {
        List<String> parts = new ArrayList<>();
        Integer results = run.results();
        parts.add(results == null ? "results not reported"
                : results + (results == 1 ? " result" : " results"));
        if (run.succeeded() == null) {
            parts.add("success not reported");
        } else {
            parts.add(run.succeeded() ? "ran successfully" : "did not succeed");
        }
        if (run.errors() != null && run.errors() > 0) {
            parts.add(run.errors() + (run.errors() == 1 ? " error" : " errors"));
        }
        if (run.warnings() != null && run.warnings() > 0) {
            parts.add(run.warnings() + (run.warnings() == 1 ? " warning" : " warnings"));
        }
        Integer artifacts = run.artifacts();
        parts.add(artifacts == null ? "files scanned not reported"
                : artifacts + (artifacts == 1 ? " file listed" : " files listed"));
        return String.join(", ", parts);
    }
}
