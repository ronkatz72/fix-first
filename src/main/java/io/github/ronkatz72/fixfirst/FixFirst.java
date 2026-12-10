package io.github.ronkatz72.fixfirst;

import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.IntelLoadException;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.dedupe.Duplicates;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.report.TextReport;
import io.github.ronkatz72.fixfirst.sarif.SarifParseException;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;

import java.io.PrintStream;
import java.math.BigDecimal;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Command line entry point.
 *
 * <pre>
 * java -jar fix-first.jar --kev known_exploited_vulnerabilities.json \
 *     --epss epss_scores-current.csv.gz semgrep.sarif trivy.sarif gitleaks.sarif
 * </pre>
 */
public final class FixFirst {

    static final int EXIT_OK = 0;
    static final int EXIT_USAGE = 2;
    static final int EXIT_INPUT_ERROR = 3;

    private static final String USAGE = """
            Usage: fix-first [options] [--] <file.sarif> [<file.sarif> ...]

            Reads SARIF files from one or more security scanners and prints
            the findings ordered by what to fix first.

            Exploitation data (optional, recommended):
              --kev FILE             CISA Known Exploited Vulnerabilities catalog (JSON).
                                     Findings with a CVE in it become critical.
              --epss FILE            FIRST EPSS scores (CSV, gzipped or not). Findings
                                     at or above the threshold are raised one level.
              --epss-threshold N     EPSS score from 0 to 1 that raises priority
                                     (default 0.1, a 10% chance of exploitation).

            Download the data files with:
              curl -sSfLO https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
              curl -sSfLO https://epss.empiricalsecurity.com/epss_scores-current.csv.gz

            Other options:
              --include-suppressed   Also list findings the scanner marked as
                                     suppressed (ignore comments, baselines).
              -h, --help             Show this help and exit.
              --                     Treat every following argument as a file,
                                     even if it starts with '-'.

            Options that take a value accept "--kev FILE" and "--kev=FILE".
            """;

    private static final List<String> VALUE_OPTIONS = List.of("--kev", "--epss", "--epss-threshold");

    private FixFirst() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        List<String> files = new ArrayList<>();
        Map<String, String> values = new HashMap<>();
        boolean optionsEnded = false;
        boolean help = false;
        boolean includeSuppressed = false;
        String usageError = null;
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (optionsEnded || !arg.startsWith("-")) {
                files.add(arg);
            } else if ("--".equals(arg)) {
                optionsEnded = true;
            } else if ("-h".equals(arg) || "--help".equals(arg)) {
                help = true;
            } else if ("--include-suppressed".equals(arg)) {
                includeSuppressed = true;
            } else {
                String name = arg.contains("=") ? arg.substring(0, arg.indexOf('=')) : arg;
                if (!VALUE_OPTIONS.contains(name)) {
                    usageError = usageError != null ? usageError : "unknown option: " + arg;
                } else if (values.containsKey(name)) {
                    // Last-wins would silently ignore a value, which is easy to miss when a CI
                    // script assembles the command line from several places.
                    usageError = usageError != null ? usageError : name + " given more than once";
                } else if (arg.contains("=")) {
                    values.put(name, arg.substring(arg.indexOf('=') + 1));
                } else if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
                    values.put(name, args[++i]);
                } else {
                    // Also when the next argument is an option: "--kev --epss x" would otherwise
                    // read "--epss" as the KEV file name. A value that really starts with "-"
                    // can be given as --kev=-file.
                    usageError = usageError != null ? usageError : "missing value for " + name;
                }
            }
        }

        // Help wins wherever it appears before "--", like most command line tools (git, mvn).
        // Nothing is read or ranked when help is shown, so no invalid value takes effect.
        if (help) {
            out.print(USAGE);
            return EXIT_OK;
        }
        double threshold = Prioritizer.DEFAULT_EPSS_THRESHOLD;
        if (usageError == null && values.containsKey("--epss-threshold")) {
            try {
                threshold = Double.parseDouble(values.get("--epss-threshold"));
            } catch (NumberFormatException e) {
                threshold = Double.NaN;
            }
            if (!(threshold >= 0.0 && threshold <= 1.0)) {
                usageError = "--epss-threshold must be a number from 0 to 1, was: " + values.get("--epss-threshold");
            }
        }
        if (usageError == null && files.isEmpty()) {
            usageError = "no input files";
        }
        if (usageError != null) {
            error(err, usageError);
            err.print(USAGE);
            return EXIT_USAGE;
        }

        KevCatalog kev = KevCatalog.empty();
        EpssScores epss = EpssScores.empty();
        List<String> intel = new ArrayList<>();
        try {
            if (values.containsKey("--kev")) {
                kev = KevCatalog.load(Path.of(values.get("--kev")));
                intel.add(String.format(Locale.ROOT, "CISA KEV %s (%d CVEs)",
                        kev.version().isEmpty() ? "catalog" : kev.version(), kev.size()));
            }
            if (values.containsKey("--epss")) {
                epss = EpssScores.load(Path.of(values.get("--epss")));
                intel.add(String.format(Locale.ROOT, "EPSS %s(%d CVEs, threshold %s)",
                        epss.scoreDate().isEmpty() ? "" : epss.scoreDate() + " ", epss.size(),
                        BigDecimal.valueOf(threshold).stripTrailingZeros().toPlainString()));
            }
        } catch (IntelLoadException e) {
            error(err, e.getMessage());
            return EXIT_INPUT_ERROR;
        } catch (InvalidPathException e) {
            error(err, "invalid path: " + e.getInput());
            return EXIT_INPUT_ERROR;
        }

        SarifParser parser = new SarifParser();
        List<Finding> findings = new ArrayList<>();
        for (String arg : files) {
            try {
                findings.addAll(parser.parse(Path.of(arg)));
            } catch (SarifParseException e) {
                error(err, e.getMessage());
                return EXIT_INPUT_ERROR;
            } catch (InvalidPathException e) {
                error(err, "invalid path: " + arg);
                return EXIT_INPUT_ERROR;
            }
        }

        List<RankedFinding> ranked = Duplicates.merge(new Prioritizer(kev, epss, threshold).rank(findings));
        TextReport.print(ranked, out, includeSuppressed, String.join(", ", intel));
        return EXIT_OK;
    }

    /**
     * Error messages contain untrusted text: argument values, file names (often produced by a
     * glob over a repository in CI) and parser messages that quote parts of the input file.
     * They are cleaned the same way as the report, so they cannot inject terminal escape
     * sequences or fake lines either.
     */
    private static void error(PrintStream err, String message) {
        err.println("error: " + TextReport.clean(String.valueOf(message)));
    }
}
