package io.github.ronkatz72.fixfirst;

import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.IntelLoadException;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.dedupe.Duplicates;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.report.ReportContext;
import io.github.ronkatz72.fixfirst.report.ReportFormat;
import io.github.ronkatz72.fixfirst.report.SarifReport;
import io.github.ronkatz72.fixfirst.report.TextReport;
import io.github.ronkatz72.fixfirst.sarif.SarifParseException;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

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
    static final int EXIT_OUTPUT_ERROR = 4;
    /** The report was written, and a --fail-on condition was met. */
    static final int EXIT_FAIL_ON = 5;

    private static final String USAGE = """
            Usage: fix-first [options] [--] <file.sarif> [<file.sarif> ...]

            Reads SARIF files from one or more security scanners and reports
            the findings ordered by what to fix first, each issue once.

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

            Output:
              --format FORMAT        text (default) for people, json for scripts,
                                     or sarif for GitHub code scanning and other
                                     tools that read SARIF.
              --output FILE          Write the report to FILE instead of standard
                                     output. An existing file is replaced. fix-first
                                     reports in the input (an earlier run's file
                                     matched by *.sarif) are skipped.
              --keep-previous        Before replacing FILE, rename it to
                                     FILE.<date and time it was written>.

            Failing a build:
              --fail-on LEVEL        Exit with 5 if any finding has a priority of LEVEL
                                     or above: critical, high, medium, low or info.
                                     The report is written first. Suppressed findings
                                     do not count.

            Other options:
              --include-suppressed   Also list findings the scanner marked as
                                     suppressed (ignore comments, baselines).
              -h, --help             Show this help and exit.
              --                     Treat every following argument as a file,
                                     even if it starts with '-'.

            Options that take a value accept "--kev FILE" and "--kev=FILE".

            Exit codes: 0 report written, 2 usage error, 3 an input file could not
            be read, 4 the report could not be written, 5 report written and a
            --fail-on condition was met.
            """;

    private static final List<String> VALUE_OPTIONS =
            List.of("--kev", "--epss", "--epss-threshold", "--format", "--output", "--fail-on");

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
        boolean keepPrevious = false;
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
            } else if ("--keep-previous".equals(arg)) {
                keepPrevious = true;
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
        ReportFormat format = ReportFormat.named("text").orElseThrow();
        if (usageError == null && values.containsKey("--format")) {
            format = ReportFormat.named(values.get("--format")).orElse(null);
            if (format == null) {
                usageError = "--format must be text, json or sarif, was: " + values.get("--format");
            }
        }
        Severity failOn = null;
        if (usageError == null && values.containsKey("--fail-on")) {
            failOn = severityNamed(values.get("--fail-on")).orElse(null);
            if (failOn == null) {
                usageError = "--fail-on must be critical, high, medium, low or info, was: "
                        + values.get("--fail-on");
            }
        }
        if (usageError == null && keepPrevious && !values.containsKey("--output")) {
            usageError = "--keep-previous needs --output";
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
        ReportContext.Kev kevUsed = null;
        ReportContext.Epss epssUsed = null;
        try {
            if (values.containsKey("--kev")) {
                kev = KevCatalog.load(Path.of(values.get("--kev")));
                kevUsed = new ReportContext.Kev(kev.version(), kev.size());
            }
            if (values.containsKey("--epss")) {
                epss = EpssScores.load(Path.of(values.get("--epss")));
                epssUsed = new ReportContext.Epss(epss.scoreDate(), epss.size(), threshold);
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
                Path input = Path.of(arg);
                SarifParser.Parsed parsed = parser.parseFile(input);
                boolean ownReport = !parsed.tools().isEmpty()
                        && parsed.tools().stream().allMatch(SarifReport.TOOL_NAME::equals);
                if (sameFile(input, values.get("--output")) && !ownReport) {
                    // Writing the report would replace a scanner's results.
                    error(err, "--output must not be one of the scanner files: " + arg);
                    return EXIT_USAGE;
                }
                // A glob such as *.sarif also matches the report of an earlier run, often the
                // very file this run writes. Read as input, it would bring back findings that
                // have since been fixed and count every other finding twice, so fix-first's
                // own reports are skipped.
                List<Finding> scanned = parsed.findings().stream()
                        .filter(f -> !SarifReport.TOOL_NAME.equals(f.tool()))
                        .toList();
                if (ownReport) {
                    warning(err, "skipped " + arg + ": a fix-first report, not scanner output");
                } else if (scanned.size() < parsed.findings().size()) {
                    warning(err, "skipped the fix-first results in " + arg);
                }
                findings.addAll(scanned);
            } catch (SarifParseException e) {
                error(err, e.getMessage());
                return EXIT_INPUT_ERROR;
            } catch (InvalidPathException e) {
                error(err, "invalid path: " + arg);
                return EXIT_INPUT_ERROR;
            }
        }

        List<RankedFinding> ranked = Duplicates.merge(new Prioritizer(kev, epss, threshold).rank(findings));
        ReportContext context = new ReportContext(includeSuppressed, kevUsed, epssUsed);
        if (!values.containsKey("--output")) {
            try {
                format.write(ranked, context, out);
            } catch (IOException e) {
                error(err, "cannot write the report: " + e.getMessage());
                return EXIT_OUTPUT_ERROR;
            }
            return failOn(ranked, failOn, err);
        }
        String target = values.get("--output");
        if (keepPrevious) {
            try {
                // On standard error, like the warnings: standard output stays the report's alone.
                keepPrevious(Path.of(target)).ifPresent(kept ->
                        err.println("note: kept the previous report as " + TextReport.clean(kept.toString())));
            } catch (IOException | InvalidPathException e) {
                error(err, "cannot keep the previous " + target + ": " + e.getMessage());
                return EXIT_OUTPUT_ERROR;
            }
        }
        try (OutputStream file = new BufferedOutputStream(Files.newOutputStream(Path.of(target)))) {
            format.write(ranked, context, file);
        } catch (FileSystemException e) {
            // Its message repeats the path; the reason alone reads better after ours.
            String reason = e.getReason() != null ? e.getReason()
                    : e instanceof NoSuchFileException ? "no such directory"
                    : e instanceof AccessDeniedException ? "permission denied"
                    : e.getClass().getSimpleName();
            error(err, "cannot write " + target + ": " + reason);
            return EXIT_OUTPUT_ERROR;
        } catch (IOException | InvalidPathException e) {
            error(err, "cannot write " + target + ": " + e.getMessage());
            return EXIT_OUTPUT_ERROR;
        }
        return failOn(ranked, failOn, err);
    }

    /**
     * The exit code once the report is written: {@link #EXIT_FAIL_ON} when a finding that
     * the scanner did not suppress has a priority of {@code level} or above. The reason goes
     * to standard error, not into the report, so the report is the same with or without
     * --fail-on and standard output stays the report's alone.
     */
    static int failOn(List<RankedFinding> ranked, Severity level, PrintStream err) {
        if (level == null) {
            return EXIT_OK;
        }
        // Severity is declared from CRITICAL down, so "at or above" is "ordinal at most".
        long count = ranked.stream()
                .filter(r -> !r.finding().suppressed())
                .filter(r -> r.priority().ordinal() <= level.ordinal())
                .count();
        if (count == 0) {
            return EXIT_OK;
        }
        String name = level.name().toLowerCase(Locale.ROOT);
        err.println("failing: " + count + (count == 1 ? " finding" : " findings")
                + " at " + name + (level == Severity.CRITICAL ? "" : " or above")
                + " (--fail-on " + name + ")");
        return EXIT_FAIL_ON;
    }

    static Optional<Severity> severityNamed(String name) {
        for (Severity s : Severity.values()) {
            if (s.name().equalsIgnoreCase(name)) {
                return Optional.of(s);
            }
        }
        return Optional.empty();
    }

    private static final DateTimeFormatter KEPT_SUFFIX =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH-mm-ss").withZone(ZoneId.systemDefault());

    /**
     * Renames an existing report to "report.sarif.2026-12-10T12-31-05", the local time it was
     * last written. The date goes after the extension, so a later "*.sarif" does not match
     * the kept copies. A copy kept within the same second gets "-2", "-3" and so on.
     *
     * @return the name it was kept under, or empty when there was no file to keep
     */
    static Optional<Path> keepPrevious(Path report) throws IOException {
        if (!Files.isRegularFile(report)) {
            return Optional.empty();
        }
        String stamp = KEPT_SUFFIX.format(Files.getLastModifiedTime(report).toInstant());
        String name = report.getFileName() + "." + stamp;
        for (int n = 2; ; n++) {
            Path kept = report.resolveSibling(name);
            try {
                // Not REPLACE_EXISTING: an earlier copy is never overwritten.
                return Optional.of(Files.move(report, kept));
            } catch (FileAlreadyExistsException e) {
                name = report.getFileName() + "." + stamp + "-" + n;
            }
        }
    }

    /** True when OUTPUT is given and names the same existing file as INPUT. */
    private static boolean sameFile(Path input, String output) {
        if (output == null) {
            return false;
        }
        try {
            Path target = Path.of(output);
            return Files.exists(target) && Files.isSameFile(input, target);
        } catch (IOException | InvalidPathException e) {
            return false;
        }
    }

    private static void warning(PrintStream err, String message) {
        err.println("warning: " + TextReport.clean(String.valueOf(message)));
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
