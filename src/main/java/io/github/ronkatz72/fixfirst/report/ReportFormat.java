package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.io.IOException;
import java.io.OutputStream;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/** A way to write the ranked findings: text and Markdown for people, JSON and SARIF for other tools. */
public interface ReportFormat {

    /**
     * @param ranked  findings in the order to fix them, duplicates merged
     * @param context options and the exploitation data used
     * @param out     where to write; not closed
     */
    void write(List<RankedFinding> ranked, ReportContext context, OutputStream out) throws IOException;

    /** The format for a --format value: text, json, markdown or sarif, in any case. */
    static Optional<ReportFormat> named(String name) {
        return Optional.ofNullable(switch (name.toLowerCase(Locale.ROOT)) {
            case "text" -> new TextReport();
            case "json" -> new JsonReport();
            case "markdown" -> new MarkdownReport();
            case "sarif" -> new SarifReport();
            default -> null;
        });
    }
}
