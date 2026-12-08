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
            Usage: fix-first <file.sarif> [<file.sarif> ...]

            Reads SARIF files from one or more security scanners and prints
            the findings ordered by what to fix first.
            """;

    private FixFirst() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0 || "-h".equals(args[0]) || "--help".equals(args[0])) {
            (args.length == 0 ? err : out).print(USAGE);
            return args.length == 0 ? EXIT_USAGE : EXIT_OK;
        }

        SarifParser parser = new SarifParser();
        List<Finding> findings = new ArrayList<>();
        for (String arg : args) {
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

        TextReport.print(findings, out);
        return EXIT_OK;
    }
}
