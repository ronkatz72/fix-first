package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * How many findings each scanner reported, for the summary of a report: whether every scanner
 * took part is the first thing to check about a report of several.
 *
 * <p>A merged issue counts for every scanner that reported it, as each did report it, so the
 * counts add up to more than the number of findings by the duplicates that were merged. The
 * scanners are in the order of their counts, the largest first, then by name.
 */
final class ScannerCounts {

    private ScannerCounts() {
    }

    /** @param active the findings that the report lists, suppressed ones left out */
    static Map<String, Integer> of(List<RankedFinding> active) {
        Map<String, Integer> counts = new TreeMap<>();
        for (RankedFinding r : active) {
            // Every report, not the names of the tools: that the counts add up to the findings
            // plus the duplicates that were merged then holds by construction.
            counts.merge(r.finding().tool(), 1, Integer::sum);
            for (Finding duplicate : r.duplicates()) {
                counts.merge(duplicate.tool(), 1, Integer::sum);
            }
        }
        Map<String, Integer> sorted = new LinkedHashMap<>();
        counts.entrySet().stream()
                .sorted(Map.Entry.<String, Integer>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .forEach(e -> sorted.put(e.getKey(), e.getValue()));
        return sorted;
    }
}
