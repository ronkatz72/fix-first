package io.github.ronkatz72.fixfirst;

import io.github.ronkatz72.fixfirst.baseline.Baseline;
import io.github.ronkatz72.fixfirst.baseline.BaselineLoadException;
import io.github.ronkatz72.fixfirst.dedupe.Fingerprint;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionEntry;
import io.github.ronkatz72.fixfirst.exceptions.Exceptions;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionsFile;
import io.github.ronkatz72.fixfirst.exceptions.ExceptionsLoadException;
import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.IntelLoadException;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.RunCoverage;
import io.github.ronkatz72.fixfirst.model.Severity;
import io.github.ronkatz72.fixfirst.dedupe.Duplicates;
import io.github.ronkatz72.fixfirst.prioritize.Prioritizer;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;
import io.github.ronkatz72.fixfirst.report.Inputs;
import io.github.ronkatz72.fixfirst.report.ReportContext;
import io.github.ronkatz72.fixfirst.report.ReportFormat;
import io.github.ronkatz72.fixfirst.report.RunInfo;
import io.github.ronkatz72.fixfirst.report.SarifReport;
import io.github.ronkatz72.fixfirst.report.TextReport;
import io.github.ronkatz72.fixfirst.sarif.SarifParseException;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;

import java.io.BufferedOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Predicate;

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
    /** {@code verify}: a file differs from the report's hash, or one is missing or extra. */
    static final int EXIT_VERIFY_MISMATCH = Verify.EXIT_MISMATCH;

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

            fix-first.sh and fix-first.ps1 download them once a day, keep them in a
            cache and pass them on. To download them yourself:
              curl -sSfLO https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
              curl -sSfLO https://epss.empiricalsecurity.com/epss_scores-current.csv.gz

            Output:
              --format FORMAT        text (default) for people, markdown for pull
                                     request comments and workflow summaries, json
                                     for scripts, or sarif for GitHub code scanning
                                     and other tools that read SARIF.
              --output FILE          Write the report to FILE instead of standard
                                     output. An existing file is replaced. fix-first
                                     reports in the input (an earlier run's file
                                     matched by *.sarif) are skipped.
              --keep-previous        Before replacing FILE, rename it to
                                     FILE.<date and time it was written>.

            Comparing with an earlier run:
              --baseline FILE        A JSON report of an earlier run. Each finding is marked
                                     new, disclosed (a new advisory for a package that was
                                     there), raised, lowered or unchanged, and the
                                     summary counts the ones that are fixed. The ranking
                                     does not change.

            Failing a build:
              --fail-on LEVEL        Exit with 5 if any finding has a priority of LEVEL
                                     or above: critical, high, medium, low or info.
                                     The report is written first. Suppressed findings
                                     do not count.
              --fail-on-new LEVEL    With --baseline: exit with 5 if a new finding has a
                                     priority of LEVEL or above.
              --fail-on-raised LEVEL With --baseline: exit with 5 if a disclosed or raised
                                     finding has a priority of LEVEL or above.

            Exceptions:
              --exceptions-soon DAYS Count an exception as ending soon when it expires within
                                     DAYS days of --run-date (0 to 3650, default 14). The
                                     run says how many there are; the report does not change.
              --exceptions FILE      A JSON file of findings the team accepts until a date,
                                     each with a reason and an approver: {"exceptions":
                                     [{"cve": "CVE-2021-44228", "package": "group:name",
                                     "reason": "...", "approvedBy": "...", "expires":
                                     "2027-03-31"}]}. An accepted finding stays in the
                                     report and does not count for --fail-on, --fail-on-new
                                     or --fail-on-raised. An exception applies through
                                     the day it expires. Needs --run-date, because
                                     fix-first does not read the clock.

            Where the report came from (optional; fix-first does not read the clock,
            so these come from you and the same input gives the same report):
              --run-date VALUE       When the scan ran: a date such as 2026-12-26 or a UTC
                                     time such as 2026-12-26T03:00:00Z.
              --run-id TEXT          An identifier of the run, such as the CI run id: up to
                                     64 letters, digits and . _ - : /
              --commit-sha SHA       The commit that was scanned: 40 or 64 lower case
                                     hexadecimal characters.

            Other options:
              --include-suppressed   Also list findings the scanner marked as
                                     suppressed (ignore comments, baselines).
              --by-package[=N]       Add a section to the text or Markdown report
                                     that groups dependency findings by package,
                                     most urgent first. With =N, list only the
                                     first N packages. The JSON report always has
                                     all of them.
              -h, --help             Show this help and exit.
              --                     Treat every following argument as a file,
                                     even if it starts with '-'.

            Options that take a value accept "--kev FILE" and "--kev=FILE".

            To check files against the input hashes that a report records, see
            "fix-first verify --help". To write the exceptions editor page into a
            folder, see "fix-first editor --help".

            Exit codes: 0 report written, 2 usage error, 3 an input file could not
            be read, 4 the report could not be written, 5 report written and a
            --fail-on condition was met.
            """;

    private static final List<String> VALUE_OPTIONS =
            List.of("--kev", "--epss", "--epss-threshold", "--format", "--output", "--fail-on",
                    "--baseline", "--fail-on-new", "--fail-on-raised", "--run-date", "--run-id", "--commit-sha",
                    "--exceptions", "--exceptions-soon");

    /** How many days before its end date an exception is counted as ending soon, unless --exceptions-soon says otherwise. */
    static final int DEFAULT_SOON_DAYS = 14;

    private FixFirst() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        // "verify" as the first argument is the command that checks files against a report. A scanner
        // file that is really called verify can be given as ./verify.
        if (args.length > 0 && "verify".equals(args[0])) {
            return Verify.run(Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        // The same for "editor": it writes the exceptions editor page into a folder.
        if (args.length > 0 && "editor".equals(args[0])) {
            return EditorCommand.run(Arrays.copyOfRange(args, 1, args.length), out, err);
        }
        List<String> files = new ArrayList<>();
        Map<String, String> values = new HashMap<>();
        boolean optionsEnded = false;
        boolean help = false;
        boolean includeSuppressed = false;
        int byPackage = 0;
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
            } else if ("--by-package".equals(arg) || arg.startsWith("--by-package=")) {
                if (byPackage != 0) {
                    usageError = usageError != null ? usageError : "--by-package given more than once";
                } else if (arg.length() == "--by-package".length()) {
                    byPackage = ReportContext.ALL_PACKAGES;
                } else {
                    // The value only with "=": "--by-package 10" would read 10 as a file.
                    String value = arg.substring("--by-package=".length());
                    try {
                        byPackage = Integer.parseInt(value);
                    } catch (NumberFormatException e) {
                        byPackage = 0;
                    }
                    if (byPackage < 1) {
                        byPackage = 0;
                        usageError = usageError != null ? usageError
                                : "--by-package=N needs a whole number from 1 to " + Integer.MAX_VALUE
                                + ", was: " + value;
                    }
                }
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
                usageError = "--format must be text, json, markdown or sarif, was: " + values.get("--format");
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
        Severity failOnNew = null;
        Severity failOnRaised = null;
        for (String option : List.of("--fail-on-new", "--fail-on-raised")) {
            if (usageError != null || !values.containsKey(option)) {
                continue;
            }
            Severity level = severityNamed(values.get(option)).orElse(null);
            if (level == null) {
                usageError = option + " must be critical, high, medium, low or info, was: " + values.get(option);
            } else if (!values.containsKey("--baseline")) {
                // Without a baseline nothing is new, so the option could never fail: a build
                // that was meant to be gated would pass.
                usageError = option + " needs --baseline";
            } else if (option.equals("--fail-on-new")) {
                failOnNew = level;
            } else {
                failOnRaised = level;
            }
        }
        if (usageError == null && keepPrevious && !values.containsKey("--output")) {
            usageError = "--keep-previous needs --output";
        }
        RunInfo run = null;
        if (usageError == null) {
            try {
                run = RunInfo.ofOrNull(values.get("--run-date"), values.get("--run-id"), values.get("--commit-sha"));
            } catch (IllegalArgumentException e) {
                usageError = e.getMessage();
            }
        }
        if (usageError == null && values.containsKey("--exceptions") && (run == null || run.date() == null)) {
            // Without the day, the same file would give a different report tomorrow, or an
            // exception that ended would go on being accepted.
            usageError = "--exceptions needs --run-date, because fix-first does not read the clock";
        }
        int soonDays = DEFAULT_SOON_DAYS;
        if (usageError == null && values.containsKey("--exceptions-soon")) {
            String text = values.get("--exceptions-soon");
            if (!values.containsKey("--exceptions")) {
                usageError = "--exceptions-soon needs --exceptions";
            } else if (!text.matches("[0-9]{1,4}") || Integer.parseInt(text) > 3650) {
                usageError = "--exceptions-soon must be a whole number of days from 0 to 3650, was: " + text;
            } else {
                soonDays = Integer.parseInt(text);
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
        ReportContext.Kev kevUsed = null;
        ReportContext.Epss epssUsed = null;
        Baseline baseline = null;
        ExceptionsFile exceptionsFile = null;
        try {
            if (values.containsKey("--kev")) {
                kev = KevCatalog.load(Path.of(values.get("--kev")));
                kevUsed = new ReportContext.Kev(kev.version(), kev.size(), kev);
            }
            if (values.containsKey("--epss")) {
                epss = EpssScores.load(Path.of(values.get("--epss")));
                epssUsed = new ReportContext.Epss(epss.scoreDate(), epss.size(), threshold);
            }
            if (values.containsKey("--baseline")) {
                // A baseline that cannot be read stops the run: going on without the
                // comparison would look like a comparison that found nothing.
                baseline = Baseline.load(Path.of(values.get("--baseline")));
            }
            if (values.containsKey("--exceptions")) {
                // Like a baseline: going on without the file would turn every accepted finding
                // into a failure, or, worse, a damaged entry into a finding nobody looks at.
                exceptionsFile = ExceptionsFile.load(Path.of(values.get("--exceptions")));
            }
        } catch (IntelLoadException | BaselineLoadException | ExceptionsLoadException e) {
            error(err, e.getMessage());
            return EXIT_INPUT_ERROR;
        } catch (InvalidPathException e) {
            error(err, "invalid path: " + e.getInput());
            return EXIT_INPUT_ERROR;
        }

        SarifParser parser = new SarifParser();
        List<Finding> findings = new ArrayList<>();
        List<RunCoverage> coverage = new ArrayList<>();
        List<Inputs.Sarif> sarifInputs = new ArrayList<>();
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
                if (!ownReport) {
                    // Only scanner files: the report of an earlier run among the input is skipped.
                    Path fileName = input.getFileName();
                    sarifInputs.add(new Inputs.Sarif(fileName == null ? null : fileName.toString(),
                            parsed.sha256()));
                    for (RunCoverage scan : parsed.runs()) {
                        if (SarifReport.TOOL_NAME.equals(scan.tool())) {
                            continue;
                        }
                        coverage.add(scan);
                        if (scan.reportsProblem()) {
                            String errors = scan.errors() != null && scan.errors() > 0
                                    ? "had " + scan.errors() + (scan.errors() == 1 ? " error" : " errors") : "";
                            String problem = Boolean.FALSE.equals(scan.succeeded())
                                    ? "did not succeed" + (errors.isEmpty() ? "" : " and " + errors) : errors;
                            warning(err, arg + ": " + scan.tool() + " reports that its run " + problem
                                    + ", so its results may be incomplete");
                        }
                    }
                }
            } catch (SarifParseException e) {
                error(err, e.getMessage());
                return EXIT_INPUT_ERROR;
            } catch (InvalidPathException e) {
                error(err, "invalid path: " + arg);
                return EXIT_INPUT_ERROR;
            }
        }

        List<RankedFinding> ranked = Duplicates.merge(new Prioritizer(kev, epss, threshold).rank(findings));
        Exceptions exceptions = Exceptions.NONE;
        if (exceptionsFile != null) {
            exceptions = Exceptions.apply(exceptionsFile, ranked, Fingerprint.v2WithMerged(ranked), run.day());
            exceptionNotes(exceptions, ranked, run.day(), soonDays, err);
        }
        ReportContext context = new ReportContext(includeSuppressed, kevUsed, epssUsed, baseline, byPackage, run, coverage,
                new Inputs(sarifInputs, kev.sha256(), epss.sha256(),
                        exceptionsFile == null ? null : exceptionsFile.sha256()),
                exceptions);
        if (!values.containsKey("--output")) {
            try {
                format.write(ranked, context, out);
            } catch (IOException e) {
                error(err, "cannot write the report: " + e.getMessage());
                return EXIT_OUTPUT_ERROR;
            }
            return failures(ranked, failOn, baseline, failOnNew, failOnRaised, exceptions, err);
        }
        Path target;
        try {
            target = Path.of(values.get("--output"));
        } catch (InvalidPathException e) {
            error(err, "cannot write " + values.get("--output") + ": " + e.getMessage());
            return EXIT_OUTPUT_ERROR;
        }
        String shown = values.get("--output");
        if (Files.isDirectory(target)) {
            // A move with REPLACE_EXISTING would replace an empty directory with the report.
            error(err, "cannot write " + shown + ": is a directory");
            return EXIT_OUTPUT_ERROR;
        }
        // The report goes to a temporary file first. Only once it is complete does it replace
        // the --output file, so after any failure that name holds a whole report: the new one
        // or the previous one, never a partial file.
        Path temp;
        try {
            ReportFormat chosen = format;
            temp = writeTemporary(target, stream -> chosen.write(ranked, context, stream));
        } catch (IOException e) {
            error(err, "cannot write " + shown + ": " + reason(e));
            return EXIT_OUTPUT_ERROR;
        }
        Optional<Path> kept = Optional.empty();
        if (keepPrevious) {
            try {
                kept = keepPrevious(target);
            } catch (IOException e) {
                deleteQuietly(temp);
                error(err, "cannot keep the previous " + shown + ": " + reason(e));
                return EXIT_OUTPUT_ERROR;
            }
        }
        try {
            replace(temp, target, err);
        } catch (IOException e) {
            deleteQuietly(temp);
            error(err, "cannot write " + shown + ": " + reason(e));
            kept.ifPresent(k -> restorePrevious(k, target, err));
            return EXIT_OUTPUT_ERROR;
        }
        // On standard error, like the warnings: standard output stays the report's alone.
        kept.ifPresent(k -> err.println("note: kept the previous report as " + TextReport.clean(k.toString())));
        return failures(ranked, failOn, baseline, failOnNew, failOnRaised, exceptions, err);
    }

    /**
     * What the exceptions did, on standard error like the other notes: findings whose exception
     * ended are active again, and an entry that matches nothing is likely a finding that was
     * fixed, or an entry with a typo.
     */
    private static void exceptionNotes(Exceptions exceptions, List<RankedFinding> all, LocalDate today, int soonDays,
                                       PrintStream err) {
        // Only findings that are listed and ranked: one the scanner suppressed does not count anyway.
        List<RankedFinding> ranked = all.stream().filter(r -> !r.finding().suppressed()).toList();
        long accepted = exceptions.acceptedCount(ranked);
        if (accepted > 0) {
            // The report marks them too; this says why a listed finding does not count for the
            // failure options when the report is not read.
            err.println("note: " + accepted + (accepted == 1 ? " finding is accepted by an exception and does not"
                    : " findings are accepted by exceptions and do not") + " count for the failure options");
        }
        List<ExceptionEntry> soon = exceptions.endingSoon(today, soonDays);
        if (!soon.isEmpty()) {
            err.println("note: " + soon.size() + (soon.size() == 1 ? " exception expires" : " exceptions expire")
                    + " within " + soonDays + (soonDays == 1 ? " day" : " days") + ", "
                    + (soon.size() == 1 ? "on " : "the first on ") + soon.get(0).expires());
        }
        long expired = exceptions.expiredCount(ranked);
        if (expired > 0) {
            warning(err, expired + (expired == 1 ? " finding has an exception that has expired, so it counts again"
                    : " findings have an exception that has expired, so they count again"));
        }
        for (ExceptionEntry part : exceptions.partial()) {
            warning(err, "an exception does not accept the finding it names: " + TextReport.clean(part.describe())
                    + " (expires " + part.expires() + "). " + Exceptions.PARTIAL_ADVICE);
        }
        for (ExceptionEntry stale : exceptions.stale()) {
            warning(err, "an exception matches no finding: " + TextReport.clean(stale.describe())
                    + " (expires " + stale.expires() + "). " + Exceptions.STALE_ADVICE);
        }
    }

    /** The exit code once the report is written, for every failure option that was given. */
    static int failures(List<RankedFinding> ranked, Severity failOn, Baseline baseline, Severity failOnNew,
                        Severity failOnRaised, PrintStream err) {
        return failures(ranked, failOn, baseline, failOnNew, failOnRaised, Exceptions.NONE, err);
    }

    /**
     * The exit code once the report is written. A finding that a valid exception accepts counts
     * for none of the failure options.
     */
    static int failures(List<RankedFinding> ranked, Severity failOn, Baseline baseline, Severity failOnNew,
                        Severity failOnRaised, Exceptions exceptions, PrintStream err) {
        if (baseline != null) {
            baseline.silentScanners(ranked).forEach((tool, count) -> warning(err, "the baseline has " + count
                    + (count == 1 ? " finding" : " findings") + " from " + tool + " and this run has none; if "
                    + "that scanner did not run, or its report was empty or unreadable, they count as fixed"));
        }
        int all = failOn(ranked, failOn, exceptions, err);
        int changed = failOnChanges(ranked, baseline, failOnNew, failOnRaised, exceptions, err);
        return all == EXIT_OK && changed == EXIT_OK ? EXIT_OK : EXIT_FAIL_ON;
    }

    /**
     * {@link #EXIT_FAIL_ON} when --fail-on-new or --fail-on-raised finds what it looks for. Lowered
     * and fixed findings never fail a build, and the ranking is the same with or without
     * these options, like with --fail-on.
     */
    static int failOnChanges(List<RankedFinding> ranked, Baseline baseline, Severity onNew, Severity onRaised,
                             PrintStream err) {
        return failOnChanges(ranked, baseline, onNew, onRaised, Exceptions.NONE, err);
    }

    static int failOnChanges(List<RankedFinding> ranked, Baseline baseline, Severity onNew, Severity onRaised,
                             Exceptions exceptions, PrintStream err) {
        if (baseline == null || (onNew == null && onRaised == null)) {
            return EXIT_OK;
        }
        Map<Finding, String> v2 = Fingerprint.v2(ranked.stream().map(RankedFinding::finding).toList());
        List<String> addedLines = failingLines(ranked, r -> !exceptions.accepts(r)
                && baseline.stateOf(r, v2.get(r.finding())) == Baseline.State.NEW && atOrAbove(r, onNew));
        List<String> urgentLines = failingLines(ranked, r -> {
            Baseline.State state = baseline.stateOf(r, v2.get(r.finding()));
            return !exceptions.accepts(r) && (state == Baseline.State.DISCLOSED || state == Baseline.State.RAISED)
                    && atOrAbove(r, onRaised);
        });
        long added = addedLines.size();
        long urgent = urgentLines.size();
        if (added > 0) {
            err.println("failing: " + added + (added == 1 ? " new finding" : " new findings") + " at "
                    + levelName(onNew) + " (--fail-on-new " + name(onNew) + ")");
            listFailing(err, addedLines);
        }
        if (urgent > 0) {
            err.println("failing: " + urgent + (urgent == 1 ? " disclosed or raised finding"
                    : " disclosed or raised findings") + " at " + levelName(onRaised)
                    + " (--fail-on-raised " + name(onRaised) + ")");
            listFailing(err, urgentLines);
        }
        return added + urgent > 0 ? EXIT_FAIL_ON : EXIT_OK;
    }

    /** How many failing findings are named on standard error; the report has all of them. */
    private static final int MAX_FAILING_LISTED = 10;

    /**
     * One line for each finding that a failure option counts, numbered as the report numbers it
     * (suppressed findings have no number), so that the finding can be found in the report.
     */
    private static List<String> failingLines(List<RankedFinding> ranked, Predicate<RankedFinding> failing) {
        List<String> lines = new ArrayList<>();
        int rank = 0;
        for (RankedFinding r : ranked) {
            if (r.finding().suppressed()) {
                continue;
            }
            rank++;
            if (failing.test(r)) {
                Location where = r.finding().location();
                lines.add("  " + rank + ". " + r.priority() + " " + TextReport.clean(r.finding().ruleId())
                        + (where.uri().isEmpty() ? "" : ", " + TextReport.clean(where.uri())
                        + (where.startLine() > 0 ? ":" + where.startLine() : "")));
            }
        }
        return lines;
    }

    private static void listFailing(PrintStream err, List<String> lines) {
        lines.stream().limit(MAX_FAILING_LISTED).forEach(err::println);
        if (lines.size() > MAX_FAILING_LISTED) {
            err.println("  and " + (lines.size() - MAX_FAILING_LISTED) + " more, in the report");
        }
    }

    private static boolean atOrAbove(RankedFinding r, Severity level) {
        return level != null && r.priority().ordinal() <= level.ordinal();
    }

    private static String name(Severity level) {
        return level.name().toLowerCase(Locale.ROOT);
    }

    private static String levelName(Severity level) {
        return name(level) + (level == Severity.CRITICAL ? "" : " or above");
    }

    /**
     * The exit code once the report is written: {@link #EXIT_FAIL_ON} when a finding that
     * the scanner did not suppress has a priority of {@code level} or above. The reason goes
     * to standard error, not into the report, so the report is the same with or without
     * --fail-on and standard output stays the report's alone.
     */
    static int failOn(List<RankedFinding> ranked, Severity level, PrintStream err) {
        return failOn(ranked, level, Exceptions.NONE, err);
    }

    static int failOn(List<RankedFinding> ranked, Severity level, Exceptions exceptions, PrintStream err) {
        if (level == null) {
            return EXIT_OK;
        }
        // Severity is declared from CRITICAL down, so "at or above" is "ordinal at most".
        List<String> failing = failingLines(ranked,
                r -> !exceptions.accepts(r) && r.priority().ordinal() <= level.ordinal());
        long count = failing.size();
        if (count == 0) {
            return EXIT_OK;
        }
        String name = level.name().toLowerCase(Locale.ROOT);
        err.println("failing: " + count + (count == 1 ? " finding" : " findings")
                + " at " + name + (level == Severity.CRITICAL ? "" : " or above")
                + " (--fail-on " + name + ")");
        listFailing(err, failing);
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

    /** Writes a report to a stream; a {@link ReportFormat} bound to its findings. */
    @FunctionalInterface
    interface ReportWriter {
        void write(OutputStream out) throws IOException;
    }

    /**
     * Writes a report to a new temporary file next to {@code target}, and returns it. On
     * failure the temporary file is deleted and {@code target} is not touched.
     *
     * <p>The name, ".fix-first.sarif.1a2b3c4d.tmp" for "fix-first.sarif", is hidden on Linux and
     * macOS and does not end in ".sarif", so a file left behind by a crash is not read as a
     * scan by a later "*.sarif". It is created with the default permissions, like the report.
     */
    static Path writeTemporary(Path target, ReportWriter writer) throws IOException {
        Path dir = target.toAbsolutePath().getParent();
        Path temp = null;
        for (int attempt = 0; temp == null; attempt++) {
            Path candidate = dir.resolve("." + target.getFileName() + "."
                    + HexFormat.of().toHexDigits(RANDOM.nextInt()) + ".tmp");
            try {
                Files.newOutputStream(candidate, StandardOpenOption.CREATE_NEW).close();
                temp = candidate;
            } catch (FileAlreadyExistsException e) {
                if (attempt >= 10) {
                    throw e;
                }
            }
        }
        try (OutputStream file = new BufferedOutputStream(Files.newOutputStream(temp))) {
            writer.write(file);
        } catch (IOException | RuntimeException e) {
            deleteQuietly(temp);
            throw e;
        }
        return temp;
    }

    /**
     * Moves the complete temporary report onto {@code target} in one step, so that a reader
     * sees either the previous file or the new one. Where the file system cannot do that, it
     * falls back to a plain replace and says so.
     */
    static void replace(Path temp, Path target, PrintStream err) throws IOException {
        try {
            Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            err.println("note: this file system cannot replace " + TextReport.clean(target.toString())
                    + " in one step; replacing it in two");
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * After the new report could not be put in place, moves the previous one back from its
     * dated name, so a later step still finds a report under {@code target}, and says where
     * the previous report is either way.
     *
     * <p>Without REPLACE_EXISTING on purpose: {@code target} should be free at this point,
     * and if something is there after all, it is not overwritten.
     */
    static void restorePrevious(Path kept, Path target, PrintStream err) {
        try {
            Files.move(kept, target);
            err.println("note: the previous report is back at " + TextReport.clean(target.toString()));
        } catch (IOException e) {
            err.println("note: the previous report could not be moved back (" + reason(e)
                    + "); it is at " + TextReport.clean(kept.toString()));
        }
    }

    private static void deleteQuietly(Path file) {
        try {
            Files.deleteIfExists(file);
        } catch (IOException ignored) {
            // Best effort: the name cannot be mistaken for a report or a scan.
        }
    }

    /** The reason for a failed file operation, without the path the message would repeat. */
    private static String reason(IOException e) {
        if (e instanceof FileSystemException fse) {
            return fse.getReason() != null ? fse.getReason()
                    : e instanceof NoSuchFileException ? "no such directory"
                    : e instanceof AccessDeniedException ? "permission denied"
                    : e instanceof FileAlreadyExistsException ? "file already exists"
                    : e.getClass().getSimpleName();
        }
        return e.getMessage();
    }

    private static final SecureRandom RANDOM = new SecureRandom();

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
