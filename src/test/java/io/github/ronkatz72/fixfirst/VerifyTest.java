package io.github.ronkatz72.fixfirst;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** {@code fix-first verify}. All inputs here are invented. */
class VerifyTest {

    private static final String SCAN_A =
            "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scanner A\",\"rules\":[]}},\"results\":[]}]}";
    private static final String SCAN_B = SCAN_A.replace("Scanner A", "Scanner B");
    private static final String KEV =
            "{\"catalogVersion\":\"2026.01.01\",\"vulnerabilities\":[{\"cveID\":\"CVE-2026-0001\"}]}";
    private static final String EPSS =
            "#model_version:v2025.03.14,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2026-0001,0.5,0.9\n";

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    @TempDir
    Path dir;

    private Path a;
    private Path b;
    private Path kev;
    private Path epss;
    private Path report;

    @BeforeEach
    void aReportMadeFromFourInputs() throws Exception {
        a = dir.resolve("a.sarif");
        b = dir.resolve("b.sarif");
        kev = dir.resolve("kev.json");
        epss = dir.resolve("epss.csv.gz");
        Files.writeString(a, SCAN_A);
        Files.writeString(b, SCAN_B);
        Files.writeString(kev, KEV);
        try (GZIPOutputStream gz = new GZIPOutputStream(Files.newOutputStream(epss))) {
            gz.write(EPSS.getBytes(StandardCharsets.UTF_8));
        }
        report = dir.resolve("report.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--kev", kev.toString(),
                "--epss", epss.toString(), "--output", report.toString(), a.toString(), b.toString()},
                new PrintStream(out), new PrintStream(err)));
        out.reset();
        err.reset();
    }

    private int verify(String... args) {
        out.reset();
        err.reset();
        String[] all = new String[args.length + 1];
        all[0] = "verify";
        System.arraycopy(args, 0, all, 1, args.length);
        return FixFirst.run(all, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String output() {
        return out.toString(StandardCharsets.UTF_8);
    }

    private String errors() {
        return err.toString(StandardCharsets.UTF_8);
    }

    private static boolean hasLine(String text, String status, String label) {
        for (String line : text.split("\\R")) {
            if (line.startsWith(status + " ") && line.stripTrailing().endsWith(label)) {
                return true;
            }
        }
        return false;
    }

    @Test
    void whenEveryFileIsTheOneTheReportWasMadeFromAllInputsMatchAndTheExitCodeIsZero() {
        assertEquals(0, verify(report.toString(), a.toString(), b.toString(),
                "--kev", kev.toString(), "--epss", epss.toString()));

        assertTrue(hasLine(output(), "match", "a.sarif"), output());
        assertTrue(hasLine(output(), "match", "b.sarif"), output());
        assertTrue(hasLine(output(), "match", "KEV file"), output());
        assertTrue(hasLine(output(), "match", "EPSS file"), output());
        assertTrue(output().contains("All 4 inputs match."), output());
        assertEquals("", errors());
    }

    @Test
    void aSarifReportIsCheckedLikeAJsonReport() throws Exception {
        Path sarifReport = dir.resolve("report.sarif");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "sarif", "--output",
                sarifReport.toString(), a.toString(), b.toString()},
                new PrintStream(out), new PrintStream(err)));

        assertEquals(0, verify(sarifReport.toString(), a.toString(), b.toString()));
        assertTrue(output().contains("All 2 inputs match."), output());
    }

    @Test
    void oneChangedByteIsDifferentForThatFileOnlyAndTheExitCodeIsSix() throws Exception {
        Files.writeString(b, SCAN_B.replace("Scanner B", "Scanner C"));

        assertEquals(6, verify(report.toString(), a.toString(), b.toString(),
                "--kev", kev.toString(), "--epss", epss.toString()));

        assertTrue(hasLine(output(), "different", "b.sarif"), output());
        assertTrue(hasLine(output(), "match", "a.sarif"), output());
        assertTrue(hasLine(output(), "match", "KEV file"), output());
        assertTrue(output().contains("1 of 4 inputs did not match."), output());
    }

    @Test
    void aFileThatTheReportListsButWasNotGivenIsReportedAsNotGiven() {
        assertEquals(6, verify(report.toString(), a.toString(), "--kev", kev.toString()));

        assertTrue(hasLine(output(), "not given", "b.sarif"), output());
        assertTrue(hasLine(output(), "not given", "EPSS file"), output());
        assertTrue(output().contains("2 of 4 inputs did not match."), output());
    }

    @Test
    void aFileThatTheReportDoesNotListIsReportedAsNotInTheReport() throws Exception {
        Path extra = dir.resolve("extra.sarif");
        Files.writeString(extra, SCAN_A.replace("Scanner A", "Scanner Z"));

        assertEquals(6, verify(report.toString(), a.toString(), b.toString(), extra.toString(),
                "--kev", kev.toString(), "--epss", epss.toString()));

        assertTrue(hasLine(output(), "not in the report", "extra.sarif"), output());
        assertTrue(output().contains("1 of 5 inputs did not match."), output());
    }

    @Test
    void aKevFileGivenToAReportMadeWithoutOneIsNotInTheReport() throws Exception {
        Path plain = dir.resolve("plain.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--output", plain.toString(),
                a.toString()}, new PrintStream(out), new PrintStream(err)));

        assertEquals(6, verify(plain.toString(), a.toString(), "--kev", kev.toString()));

        assertTrue(hasLine(output(), "match", "a.sarif"), output());
        assertTrue(hasLine(output(), "not in the report", "KEV file"), output());
    }

    @Test
    void aCopyWithAnotherNameStillMatchesByItsHashAndTheLineSaysWhatItWasGivenAs() throws Exception {
        Path renamed = dir.resolve("scan copy.sarif");
        Files.copy(b, renamed);
        Files.delete(b);

        assertEquals(0, verify(report.toString(), a.toString(), renamed.toString(),
                "--kev", kev.toString(), "--epss", epss.toString()));

        assertTrue(output().contains("b.sarif  (given as scan copy.sarif)"), output());
    }

    @Test
    void twoFilesWithOneNameInDifferentFoldersAreToldApartByTheirOrder() throws Exception {
        Path one = Files.createDirectories(dir.resolve("one")).resolve("results.sarif");
        Path two = Files.createDirectories(dir.resolve("two")).resolve("results.sarif");
        Files.writeString(one, SCAN_A);
        Files.writeString(two, SCAN_B);
        Path twin = dir.resolve("twin.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--output", twin.toString(),
                one.toString(), two.toString()}, new PrintStream(out), new PrintStream(err)));

        assertEquals(0, verify(twin.toString(), one.toString(), two.toString()));
        assertEquals(6, verify(twin.toString(), two.toString(), one.toString()));
        assertEquals(2, output().split("different").length - 1, output());
    }

    @Test
    void lineEndingsAreNotConverted() throws Exception {
        Path crlf = dir.resolve("crlf.sarif");
        Files.writeString(crlf, SCAN_A.replace("{\"tool\"", "\r\n{\"tool\""));
        Path withCrlf = dir.resolve("with-crlf.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--output",
                withCrlf.toString(), crlf.toString()}, new PrintStream(out), new PrintStream(err)));

        assertEquals(0, verify(withCrlf.toString(), crlf.toString()));

        Files.writeString(crlf, SCAN_A.replace("{\"tool\"", "\n{\"tool\""));
        assertEquals(6, verify(withCrlf.toString(), crlf.toString()));
        assertTrue(hasLine(output(), "different", "crlf.sarif"), output());
    }

    @Test
    void withNothingToCheckItIsAUsageErrorAndNotASuccess() {
        assertEquals(2, verify(report.toString()));
        assertTrue(errors().contains("no files to check"), errors());
        assertEquals(2, verify());
        assertTrue(errors().contains("no report given"), errors());
    }

    @Test
    void anUnknownOptionAndAMissingValueAreUsageErrors() {
        assertEquals(2, verify("--nope", report.toString(), a.toString()));
        assertTrue(errors().contains("unknown option: --nope"), errors());
        assertEquals(2, verify(report.toString(), a.toString(), "--kev"));
        assertTrue(errors().contains("missing value for --kev"), errors());
        assertEquals(2, verify(report.toString(), "--kev", kev.toString(), "--kev=" + kev));
        assertTrue(errors().contains("--kev given more than once"), errors());
    }

    @Test
    void aReportWithoutInputsIsAnErrorAndNeverAllMatch() throws Exception {
        ObjectNode old = (ObjectNode) new ObjectMapper().readTree(report.toFile());
        old.remove("inputs");
        Path oldReport = dir.resolve("old.json");
        new ObjectMapper().writeValue(oldReport.toFile(), old);

        assertEquals(3, verify(oldReport.toString(), a.toString()));

        assertTrue(errors().contains("has no input hashes"), errors());
        assertEquals("", output());
    }

    @Test
    void aFileThatIsNotAReportAtAllIsAnError() throws Exception {
        Path text = dir.resolve("notes.txt");
        Files.writeString(text, "not json");

        assertEquals(3, verify(text.toString(), a.toString()));
        assertTrue(errors().contains("cannot read"), errors());
        assertEquals(3, verify(a.toString(), a.toString()), "a scanner file is not a fix-first report");
        assertTrue(errors().contains("has no input hashes"), errors());
    }

    @Test
    void aMissingFileOrAFolderIsAnInputError() {
        assertEquals(3, verify(report.toString(), dir.resolve("missing.sarif").toString()));
        assertTrue(errors().contains("not a regular file"), errors());
        assertEquals(3, verify(report.toString(), dir.toString()));
        assertEquals(3, verify(dir.resolve("missing.json").toString(), a.toString()));
    }

    @Test
    void aMalformedHashInTheReportIsAnErrorAndNeverAMatch() throws Exception {
        ObjectNode broken = (ObjectNode) new ObjectMapper().readTree(report.toFile());
        ((ObjectNode) broken.get("inputs").get("sarif").get(0)).put("sha256", "ABC");
        Path brokenReport = dir.resolve("broken.json");
        new ObjectMapper().writeValue(brokenReport.toFile(), broken);

        assertEquals(3, verify(brokenReport.toString(), a.toString()));
        assertTrue(errors().contains("not 64 lower case hexadecimal"), errors());
    }

    @Test
    void helpIsShownWithExitCodeZeroAndTheNormalHelpPointsToIt() {
        assertEquals(0, verify("--help"));
        assertTrue(output().contains("Usage: fix-first verify"), output());

        out.reset();
        assertEquals(0, FixFirst.run(new String[] {"--help"}, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err)));
        assertTrue(output().contains("fix-first verify --help"), output());
    }

    @Test
    void aScannerFileCalledVerifyIsStillReadWhenGivenWithAFolder() throws Exception {
        Path named = dir.resolve("verify");
        Files.writeString(named, SCAN_A);

        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", named.toString()},
                new PrintStream(out), new PrintStream(err)));
        assertFalse(output().isEmpty());
    }

    @Test
    void aLargeFileIsHashedCorrectlyAndAnnouncedOnStandardErrorOnly() throws Exception {
        // About 40 MB of valid SARIF: the document, then blanks.
        Path big = dir.resolve("big.sarif");
        byte[] blanks = new byte[1024 * 1024];
        java.util.Arrays.fill(blanks, (byte) ' ');
        try (java.io.OutputStream os = Files.newOutputStream(big)) {
            os.write(SCAN_A.getBytes(StandardCharsets.UTF_8));
            for (int i = 0; i < 40; i++) {
                os.write(blanks);
            }
        }
        Path bigReport = dir.resolve("big.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--output",
                bigReport.toString(), big.toString()}, new PrintStream(out), new PrintStream(err)));

        assertEquals(0, verify(bigReport.toString(), big.toString()));

        assertTrue(errors().startsWith("Hashing big.sarif (40.0 MB)..."), errors());
        assertFalse(output().contains("Hashing"), output());
        assertTrue(output().contains("The input matches."), output());
    }

    @Test
    void smallFilesPrintNothingExtraAndTheLimitForAnnouncingCanBeChanged() {
        assertEquals(0, verify(report.toString(), a.toString(), b.toString(),
                "--kev", kev.toString(), "--epss", epss.toString()));
        assertEquals("", errors());

        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        // Only one of the four inputs is given, so the result is a mismatch; the message is what counts.
        assertEquals(6, Verify.run(new String[] {report.toString(), a.toString()}, new PrintStream(o),
                new PrintStream(e, true, StandardCharsets.UTF_8), 1));
        assertTrue(e.toString(StandardCharsets.UTF_8).contains("Hashing a.sarif ("), e.toString(StandardCharsets.UTF_8));
    }

    /** The help text and the docs say the same things: a change to one has to reach the other. */
    @Test
    void theHelpTextAndTheDocsNameTheSameStatusesAndExitCodes() throws Exception {
        Path cli = Path.of("docs", "cli.md");
        Path formats = Path.of("docs", "output-formats.md");
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.isRegularFile(cli) && Files.isRegularFile(formats),
                "run from the project directory");
        String help = Verify.USAGE;
        String docs = Files.readString(cli);
        String exitCodes = Files.readString(formats);

        for (String status : new String[] {"match", "different", "not given", "not in the report"}) {
            assertTrue(help.contains(status), "help: " + status);
            assertTrue(docs.contains("`" + status + "`"), "docs/cli.md: " + status);
        }
        for (String option : new String[] {"--kev", "--epss", "--help"}) {
            assertTrue(help.contains(option), "help: " + option);
        }
        for (String code : new String[] {"0", "2", "3", String.valueOf(FixFirst.EXIT_VERIFY_MISMATCH)}) {
            assertTrue(help.contains(code + " "), "help: exit code " + code);
        }
        assertTrue(docs.contains("The exit code is 0 when everything matches, "
                + FixFirst.EXIT_VERIFY_MISMATCH + " when"), "docs/cli.md: exit codes");
        assertTrue(exitCodes.contains("| " + FixFirst.EXIT_VERIFY_MISMATCH + " |"),
                "docs/output-formats.md: the table of exit codes");
    }

    @Test
    void aCraftedNameInTheReportCannotFakeALineOrSendEscapeSequences() throws Exception {
        ObjectNode crafted = (ObjectNode) new ObjectMapper().readTree(report.toFile());
        ((ObjectNode) crafted.get("inputs").get("sarif").get(0))
                .put("name", "a.sarif\nmatch             fake.sarif\u001b[31m\r\u202e");
        Path craftedReport = dir.resolve("crafted.json");
        new ObjectMapper().writeValue(craftedReport.toFile(), crafted);

        verify(craftedReport.toString(), a.toString());

        // println ends a line with the line separator of the system, which is \r\n on Windows.
        String shown = output().replace("\r\n", "\n");
        assertFalse(shown.contains("\u001b"), shown);
        assertFalse(shown.contains("\r"), shown);
        assertFalse(shown.contains("\u202e"), shown);
        for (String line : shown.split("\n")) {
            assertFalse(line.startsWith("match             fake.sarif"), "a faked line: " + line);
        }
        assertTrue(shown.contains("a.sarif match fake.sarif[31m"), shown);
    }

    @Test
    void aCraftedFileNameIsCleanedInTheAnnouncementAndInTheLines() throws Exception {
        Path odd;
        try {
            odd = dir.resolve("odd\u001b[31m name.sarif");
            Files.writeString(odd, SCAN_A);
        } catch (java.nio.file.InvalidPathException | java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.assumeTrue(false, "this file system does not allow the name");
            return;
        }
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        ByteArrayOutputStream e = new ByteArrayOutputStream();
        Verify.run(new String[] {report.toString(), odd.toString()}, new PrintStream(o, true, StandardCharsets.UTF_8),
                new PrintStream(e, true, StandardCharsets.UTF_8), 1);

        assertFalse(o.toString(StandardCharsets.UTF_8).contains("\u001b"), o.toString(StandardCharsets.UTF_8));
        assertFalse(e.toString(StandardCharsets.UTF_8).contains("\u001b"), e.toString(StandardCharsets.UTF_8));
        assertTrue(e.toString(StandardCharsets.UTF_8).contains("Hashing odd[31m name.sarif"),
                e.toString(StandardCharsets.UTF_8));
    }

    @Test
    void aReportNestedDeeperThanTheLimitIsAnInputErrorWithAClearMessage() throws Exception {
        Path deep = dir.resolve("deep.json");
        Files.writeString(deep, "[".repeat(300) + "]".repeat(300));

        assertEquals(3, verify(deep.toString(), a.toString()));

        assertTrue(errors().contains("is over a limit of the parser"), errors());
        assertEquals("", output());
    }

    @Test
    void theExceptionsFileIsCheckedLikeTheOtherDataFiles() throws Exception {
        Path exceptions = dir.resolve("exceptions.json");
        Files.writeString(exceptions, "{\"exceptions\": []}");
        Path withExceptions = dir.resolve("with-exceptions.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--run-date", "2027-01-01",
                "--exceptions", exceptions.toString(), "--output", withExceptions.toString(), a.toString()},
                new PrintStream(out), new PrintStream(err)));

        assertEquals(0, verify(withExceptions.toString(), a.toString(), "--exceptions", exceptions.toString()));
        assertTrue(hasLine(output(), "match", "Exceptions file"), output());
        assertTrue(output().contains("All 2 inputs match."), output());

        Files.writeString(exceptions, "{\"exceptions\": [ ]}");
        assertEquals(6, verify(withExceptions.toString(), a.toString(), "--exceptions", exceptions.toString()));
        assertTrue(hasLine(output(), "different", "Exceptions file"), output());

        assertEquals(6, verify(withExceptions.toString(), a.toString()));
        assertTrue(hasLine(output(), "not given", "Exceptions file"), output());
    }

    @Test
    void anExceptionsFileGivenToAReportMadeWithoutOneIsNotInTheReport() throws Exception {
        Path exceptions = dir.resolve("exceptions.json");
        Files.writeString(exceptions, "{\"exceptions\": []}");
        assertEquals(6, verify(report.toString(), a.toString(), b.toString(), "--exceptions", exceptions.toString()));
        assertTrue(hasLine(output(), "not in the report", "Exceptions file"), output());
    }

    @Test
    void theExceptionsFileAloneIsEnoughToCheckAndTheOtherFilesAreNotGiven() throws Exception {
        Path exceptions = dir.resolve("exceptions.json");
        Files.writeString(exceptions, "{\"exceptions\": []}");
        Path withExceptions = dir.resolve("with-exceptions.json");
        assertEquals(FixFirst.EXIT_OK, FixFirst.run(new String[] {"--format", "json", "--run-date", "2027-01-01",
                "--exceptions", exceptions.toString(), "--output", withExceptions.toString(), a.toString()},
                new PrintStream(out), new PrintStream(err)));
        out.reset();
        err.reset();

        assertEquals(6, verify(withExceptions.toString(), "--exceptions", exceptions.toString()));
        assertTrue(hasLine(output(), "match", "Exceptions file"), output());
        assertTrue(hasLine(output(), "not given", "a.sarif"), output());
        assertFalse(errors().contains("no files to check"), errors());
    }

    @Test
    void anExceptionsFileGivenTwiceIsAUsageErrorLikeTheOtherDataFiles() throws Exception {
        Path exceptions = dir.resolve("exceptions.json");
        Files.writeString(exceptions, "{\"exceptions\": []}");
        assertEquals(2, verify(report.toString(), "--exceptions", exceptions.toString(), "--exceptions",
                exceptions.toString()));
        assertTrue(errors().contains("--exceptions given more than once"), errors());
    }
}
