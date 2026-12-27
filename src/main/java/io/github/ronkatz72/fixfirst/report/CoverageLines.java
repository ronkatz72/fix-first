package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.RunCoverage;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * Words for what a scanner run says about itself, shared by the text and Markdown reports.
 * Whatever the run does not say is written as not reported: an empty result from a scanner that
 * says nothing about what it scanned is not evidence that anything was scanned.
 */
final class CoverageLines {

    private CoverageLines() {
    }

    /**
     * The parts after the scanner's name, for example
     * {@code status unknown, 0 results, files scanned not reported}.
     */
    static String describe(RunCoverage run) {
        List<String> parts = new ArrayList<>();
        parts.add("status " + run.status().label());
        Integer results = run.results();
        parts.add(results == null ? "results not reported"
                : results + (results == 1 ? " result" : " results"));
        if (run.errors() != null && run.errors() > 0) {
            parts.add(run.errors() + (run.errors() == 1 ? " error" : " errors"));
        }
        if (run.warnings() != null && run.warnings() > 0) {
            parts.add(run.warnings() + (run.warnings() == 1 ? " warning" : " warnings"));
        }
        if (run.notes() != null && run.notes() > 0) {
            parts.add(run.notes() + (run.notes() == 1 ? " note" : " notes"));
        }
        Integer artifacts = run.artifacts();
        parts.add(artifacts == null ? "files scanned not reported"
                : artifacts + (artifacts == 1 ? " file listed" : " files listed"));
        return String.join(", ", parts);
    }

    /**
     * The sentence for a report with no findings: that this is not proof of a clean project. It
     * is null when there are findings or no scanner run was read. When a run did not complete, or
     * did not say that it did, the sentence names it, because for that scanner "no findings" may
     * mean that nothing was scanned.
     *
     * @param name how a scanner's name is written in the report (cleaned, or in a code span)
     */
    static String noFindingsNote(List<RunCoverage> coverage, int activeFindings, UnaryOperator<String> name) {
        if (activeFindings > 0 || coverage.isEmpty()) {
            return null;
        }
        Set<String> notCompleted = new LinkedHashSet<>();
        for (RunCoverage run : coverage) {
            if (run.status() != RunCoverage.Status.COMPLETED) {
                notCompleted.add(name.apply(run.tool()));
            }
        }
        if (notCompleted.isEmpty()) {
            return "No findings. A scanner's status completed is its own statement and does not say"
                    + " that the whole project was scanned.";
        }
        return "No findings, but " + String.join(", ", notCompleted)
                + (notCompleted.size() == 1 ? " did not say that it completed" : " did not say that they completed")
                + ", so for " + (notCompleted.size() == 1 ? "it" : "them")
                + " nothing here shows that anything was scanned. No findings is not proof of a clean project.";
    }
}
