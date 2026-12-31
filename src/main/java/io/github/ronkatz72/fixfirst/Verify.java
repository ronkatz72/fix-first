package io.github.ronkatz72.fixfirst;

import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.exc.StreamConstraintsException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import io.github.ronkatz72.fixfirst.model.HashingInputStream;
import io.github.ronkatz72.fixfirst.report.TextReport;
import io.github.ronkatz72.fixfirst.sarif.SarifParser;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * {@code fix-first verify}: checks files against the input hashes (the {@code inputs} part) that a
 * report records, so a kept report can be tied to the files it was made from.
 *
 * <p>Every file is hashed the way the report's hashes were made: the bytes as they are on disk,
 * a gzip file compressed. The check shows that the files are the ones the report was made from.
 * It does not show that the report itself is unchanged: whoever can change the report can change
 * the hashes in it.
 */
final class Verify {

    static final String USAGE = """
            Usage: fix-first verify [options] [--] <report> [<scanner file> ...]

            Checks files against the SHA-256 hashes of the inputs that a fix-first report
            records. <report> is a JSON or SARIF report written by fix-first 0.10.0 or later;
            the other files are the scanner files it was made from.

            Options:
              --kev FILE             The KEV file the report was made with.
              --epss FILE            The EPSS file the report was made with.
              --exceptions FILE      The exceptions file the report was made with.
              -h, --help             Show this help and exit.
              --                     Treat every following argument as a file.

            For each input, one line says match, different, not given (the report lists it,
            but no such file was given) or not in the report (a file was given that the
            report does not list). A scanner file is matched by file name; a file with
            another name is matched by its hash alone, so a copy that was renamed still
            matches. Files are hashed as they are on disk, without any conversion.

            This shows that the files are the ones the report was made from. It does not show
            that the report itself is unchanged.

            Exit codes: 0 everything matches, 2 usage error, 3 a file could not be read or the
            report has no input hashes, 6 something is different or missing.
            """;

    /** The same nesting limit as for the scanner files: a report is read with the same care. */
    private static final int MAX_NESTING_DEPTH = 200;

    private static final String MATCH = "match";

    private static final Pattern HEX_64 = Pattern.compile("[0-9a-f]{64}");

    private Verify() {
    }

    /** A hash the report records, with the name it was recorded under. */
    private record Recorded(String name, String sha256) {
    }

    /** A file given on the command line, hashed. */
    private static final class Given {
        final String name;
        final String sha256;
        boolean used;

        Given(String name, String sha256) {
            this.name = name;
            this.sha256 = sha256;
        }
    }

    /**
     * From this size a file is announced on standard error before it is hashed, so that a long
     * wait is not taken for a hang. Smaller files print nothing extra.
     */
    static final long ANNOUNCE_FROM_BYTES = 32L * 1024 * 1024;

    static int run(String[] args, PrintStream out, PrintStream err) {
        return run(args, out, err, ANNOUNCE_FROM_BYTES);
    }

    static int run(String[] args, PrintStream out, PrintStream err, long announceFromBytes) {
        List<String> positional = new ArrayList<>();
        String kevArg = null;
        String epssArg = null;
        String exceptionsArg = null;
        boolean help = false;
        boolean optionsEnded = false;
        String usageError = null;
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (optionsEnded || !arg.startsWith("-")) {
                positional.add(arg);
            } else if ("--".equals(arg)) {
                optionsEnded = true;
            } else if ("-h".equals(arg) || "--help".equals(arg)) {
                help = true;
            } else {
                String name = arg.contains("=") ? arg.substring(0, arg.indexOf('=')) : arg;
                if (!"--kev".equals(name) && !"--epss".equals(name) && !"--exceptions".equals(name)) {
                    usageError = usageError != null ? usageError : "unknown option: " + arg;
                    continue;
                }
                String value;
                if (arg.contains("=")) {
                    value = arg.substring(arg.indexOf('=') + 1);
                } else if (i + 1 < args.length && !args[i + 1].startsWith("-")) {
                    value = args[++i];
                } else {
                    usageError = usageError != null ? usageError : "missing value for " + name;
                    continue;
                }
                String earlier = "--kev".equals(name) ? kevArg : "--epss".equals(name) ? epssArg : exceptionsArg;
                if (earlier != null) {
                    usageError = usageError != null ? usageError : name + " given more than once";
                } else if ("--kev".equals(name)) {
                    kevArg = value;
                } else if ("--epss".equals(name)) {
                    epssArg = value;
                } else {
                    exceptionsArg = value;
                }
            }
        }
        if (help) {
            out.print(USAGE);
            return FixFirst.EXIT_OK;
        }
        if (usageError == null && positional.isEmpty()) {
            usageError = "no report given";
        }
        if (usageError == null && positional.size() == 1 && kevArg == null && epssArg == null
                && exceptionsArg == null) {
            // Nothing to compare: that must not look like a success.
            usageError = "no files to check";
        }
        if (usageError != null) {
            err.println("fix-first verify: " + TextReport.clean(usageError));
            err.print(USAGE);
            return FixFirst.EXIT_USAGE;
        }

        Path reportFile = Path.of(positional.get(0));
        List<Recorded> recordedSarif = new ArrayList<>();
        String recordedKev;
        String recordedEpss;
        String recordedExceptions;
        try {
            JsonNode inputs = readInputs(reportFile);
            JsonNode sarif = inputs.get("sarif");
            if (sarif == null || !sarif.isArray()) {
                throw new IOException("the inputs of the report have no \"sarif\" list");
            }
            for (JsonNode entry : sarif) {
                String name = entry.path("name").isNull() || entry.path("name").isMissingNode()
                        ? null : entry.path("name").asText();
                recordedSarif.add(new Recorded(name, hash(entry.get("sha256"))));
            }
            recordedKev = recordedHash(inputs, "kev");
            recordedEpss = recordedHash(inputs, "epss");
            recordedExceptions = recordedHash(inputs, "exceptions");
        } catch (IOException e) {
            err.println("fix-first verify: " + TextReport.clean(String.valueOf(e.getMessage())));
            return FixFirst.EXIT_INPUT_ERROR;
        }

        List<Given> givenSarif = new ArrayList<>();
        String givenKev = null;
        String givenEpss = null;
        String givenExceptions = null;
        try {
            for (String file : positional.subList(1, positional.size())) {
                Path path = Path.of(file);
                Path fileName = path.getFileName();
                givenSarif.add(new Given(fileName == null ? file : fileName.toString(),
                        sha256Of(path, err, announceFromBytes)));
            }
            if (kevArg != null) {
                givenKev = sha256Of(Path.of(kevArg), err, announceFromBytes);
            }
            if (epssArg != null) {
                givenEpss = sha256Of(Path.of(epssArg), err, announceFromBytes);
            }
            if (exceptionsArg != null) {
                givenExceptions = sha256Of(Path.of(exceptionsArg), err, announceFromBytes);
            }
        } catch (IOException e) {
            err.println("fix-first verify: " + TextReport.clean(String.valueOf(e.getMessage())));
            return FixFirst.EXIT_INPUT_ERROR;
        }

        List<String> lines = new ArrayList<>();
        int bad = 0;
        int total = 0;

        // Scanner files: the same name first, in order, then the same hash under another name.
        // Each given file is used once, so two files with one name are told apart by their order.
        String[] results = new String[recordedSarif.size()];
        // Whether an input matched is kept apart from its line, which is only for showing.
        boolean[] matched = new boolean[recordedSarif.size()];
        for (int i = 0; i < recordedSarif.size(); i++) {
            Recorded recorded = recordedSarif.get(i);
            Given sameName = null;
            for (Given given : givenSarif) {
                if (!given.used && recorded.name() != null && recorded.name().equals(given.name)) {
                    sameName = given;
                    break;
                }
            }
            if (sameName != null) {
                sameName.used = true;
                matched[i] = sameName.sha256.equals(recorded.sha256());
                results[i] = line(matched[i] ? MATCH : "different", label(recorded.name()));
            }
        }
        for (int i = 0; i < recordedSarif.size(); i++) {
            if (results[i] != null) {
                continue;
            }
            Recorded recorded = recordedSarif.get(i);
            Given sameHash = null;
            for (Given given : givenSarif) {
                if (!given.used && given.sha256.equals(recorded.sha256())) {
                    sameHash = given;
                    break;
                }
            }
            if (sameHash != null) {
                sameHash.used = true;
                matched[i] = true;
                results[i] = line(MATCH, label(recorded.name()) + "  (given as " + TextReport.clean(sameHash.name) + ")");
            } else {
                results[i] = line("not given", label(recorded.name()));
            }
        }
        for (int i = 0; i < results.length; i++) {
            lines.add(results[i]);
            total++;
            if (!matched[i]) {
                bad++;
            }
        }
        for (Given given : givenSarif) {
            if (!given.used) {
                lines.add(line("not in the report", TextReport.clean(given.name)));
                total++;
                bad++;
            }
        }

        String kev = compare("KEV file", recordedKev, givenKev, lines);
        String epss = compare("EPSS file", recordedEpss, givenEpss, lines);
        String exceptions = compare("Exceptions file", recordedExceptions, givenExceptions, lines);
        for (String status : new String[] {kev, epss, exceptions}) {
            if (status != null) {
                total++;
                if (!MATCH.equals(status)) {
                    bad++;
                }
            }
        }

        for (String line : lines) {
            out.println(line);
        }
        if (bad == 0) {
            out.println(total == 1 ? "The input matches." : "All " + total + " inputs match.");
            return FixFirst.EXIT_OK;
        }
        out.println(bad + " of " + total + (total == 1 ? " input" : " inputs") + " did not match.");
        return EXIT_MISMATCH;
    }

    /** Something differs or is missing. */
    static final int EXIT_MISMATCH = 6;

    /**
     * Compares one of the data files and adds its line; returns the status, or null when neither
     * the report nor the command line has such a file.
     */
    private static String compare(String label, String recorded, String given, List<String> lines) {
        String status;
        if (recorded == null && given == null) {
            return null;
        } else if (recorded == null) {
            status = "not in the report";
        } else if (given == null) {
            status = "not given";
        } else {
            status = recorded.equals(given) ? MATCH : "different";
        }
        lines.add(line(status, label));
        return status;
    }

    private static String readableSize(long bytes) {
        double mb = bytes / (1024.0 * 1024.0);
        return mb >= 1024
                ? String.format(java.util.Locale.ROOT, "%.1f GB", mb / 1024.0)
                : String.format(java.util.Locale.ROOT, "%.1f MB", mb);
    }

    private static String line(String status, String label) {
        return String.format("%-17s %s", status, label);
    }

    /**
     * Names come from the report and from the command line, so they can hold anything. They are
     * cleaned like the names in the other reports, so that a crafted name cannot fake a line or
     * send terminal escape sequences. Matching uses the names as they are.
     */
    private static String label(String name) {
        return name == null ? "(a file without a name)" : TextReport.clean(name);
    }

    private static String recordedHash(JsonNode inputs, String key) throws IOException {
        JsonNode node = inputs.get(key);
        if (node == null || node.isNull()) {
            return null;
        }
        return hash(node.get("sha256"));
    }

    private static String hash(JsonNode value) throws IOException {
        if (value == null || !value.isTextual() || !HEX_64.matcher(value.asText()).matches()) {
            throw new IOException("the report has a hash that is not 64 lower case hexadecimal characters");
        }
        return value.asText();
    }

    /** The {@code inputs} of a JSON report, or of the first run of a SARIF report. */
    private static JsonNode readInputs(Path reportFile) throws IOException {
        if (!Files.isRegularFile(reportFile)) {
            throw new IOException("not a regular file: " + reportFile);
        }
        if (Files.size(reportFile) > SarifParser.DEFAULT_MAX_BYTES) {
            throw new IOException("the report is too large: " + reportFile);
        }
        // The limits are enforced while reading, as for the scanner files, so they also hold for a
        // file that grew after its size was checked.
        JsonFactory factory = JsonFactory.builder()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(MAX_NESTING_DEPTH)
                        .maxDocumentLength(SarifParser.DEFAULT_MAX_BYTES)
                        .build())
                .build();
        JsonNode root;
        try (InputStream in = Files.newInputStream(reportFile)) {
            root = JsonMapper.builder(factory).build().readTree(in);
        } catch (StreamConstraintsException e) {
            throw new IOException(reportFile + " is over a limit of the parser: " + e.getOriginalMessage(), e);
        } catch (IOException e) {
            throw new IOException("cannot read " + reportFile + " as JSON: " + e.getMessage(), e);
        }
        JsonNode inputs = null;
        if (root != null && root.path("format").asText("").startsWith("fix-first/")) {
            inputs = root.get("inputs");
        } else if (root != null && root.has("runs")) {
            inputs = root.path("runs").path(0).path("properties").get("inputs");
        }
        if (inputs == null || !inputs.isObject()) {
            throw new IOException(reportFile + " has no input hashes: it is not a report of fix-first 0.10.0"
                    + " or later (the inputs part is missing)");
        }
        return inputs;
    }

    private static String sha256Of(Path file, PrintStream err, long announceFromBytes) throws IOException {
        if (!Files.isRegularFile(file)) {
            throw new IOException("not a regular file: " + file);
        }
        long size = Files.size(file);
        if (size >= announceFromBytes) {
            // Standard error, so the output that scripts read is the same with or without it.
            err.println("Hashing " + TextReport.clean(String.valueOf(file.getFileName())) + " ("
                    + readableSize(size) + ")...");
        }
        try (InputStream in = Files.newInputStream(file)) {
            HashingInputStream hashed = new HashingInputStream(in);
            return hashed.drainToHex(Long.MAX_VALUE);
        } catch (IOException e) {
            throw new IOException("cannot read " + file + ": " + e.getMessage(), e);
        }
    }
}
