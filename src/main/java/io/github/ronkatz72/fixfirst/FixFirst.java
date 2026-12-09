package io.github.ronkatz72.fixfirst;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.report.TextReport;
import io.github.ronkatz72.fixfirst.sarif.SarifParseException;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;

import java.io.PrintStream;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Command line entry point.
 *
 * <pre>
 * java -jar fix-first.jar semgrep.sarif trivy.sarif gitleaks.sarif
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

            Options:
              --include-suppressed   Also list findings the scanner marked as
                                     suppressed (ignore comments, baselines).
              -h, --help             Show this help and exit.
              --                     Treat every following argument as a file,
                                     even if it starts with '-'.
            """;

    private FixFirst() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        List<String> files = new ArrayList<>();
        boolean optionsEnded = false;
        boolean help = false;
        boolean includeSuppressed = false;
        String unknownOption = null;
        for (String arg : args) {
            if (optionsEnded || !arg.startsWith("-")) {
                files.add(arg);
            } else if ("--".equals(arg)) {
                optionsEnded = true;
            } else if ("-h".equals(arg) || "--help".equals(arg)) {
                help = true;
            } else if ("--include-suppressed".equals(arg)) {
                includeSuppressed = true;
            } else if (unknownOption == null) {
                unknownOption = arg;
            }
        }

        // Help wins wherever it appears before "--", like most command line tools.
        if (help) {
            out.print(USAGE);
            return EXIT_OK;
        }
        if (unknownOption != null) {
            err.println("error: unknown option: " + unknownOption);
            err.print(USAGE);
            return EXIT_USAGE;
        }
        if (files.isEmpty()) {
            err.println("error: no input files");
            err.print(USAGE);
            return EXIT_USAGE;
        }

        SarifParser parser = new SarifParser();
        List<Finding> findings = new ArrayList<>();
        for (String arg : files) {
            try {
                findings.addAll(parser.parse(Path.of(arg)));
            } catch (SarifParseException e) {
                err.println("error: " + e.getMessage());
                return EXIT_INPUT_ERROR;
            } catch (InvalidPathException e) {
                err.println("error: invalid path: " + arg);
                return EXIT_INPUT_ERROR;
            }
        }

        TextReport.print(findings, out, includeSuppressed);
        return EXIT_OK;
    }
}
