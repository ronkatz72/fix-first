package io.github.ronkatz72.fixfirst;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.ronkatz72.fixfirst.intel.EpssScores;
import io.github.ronkatz72.fixfirst.intel.KevCatalog;
import io.github.ronkatz72.fixfirst.model.HashingInputStream;
import io.github.ronkatz72.fixfirst.report.Inputs;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The SHA-256 of the inputs in the reports. All inputs here are invented. */
class InputHashesTest {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private static final String EMPTY_SCAN =
            "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scanner A\",\"rules\":[]}},\"results\":[]}]}";

    private static final String KEV =
            "{\"catalogVersion\":\"2026.01.01\",\"vulnerabilities\":[{\"cveID\":\"CVE-2026-0001\","
                    + "\"dateAdded\":\"2026-01-01\",\"dueDate\":\"2026-01-22\"}]}";

    private static final String EPSS =
            "#model_version:v2025.03.14,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2026-0001,0.5,0.9\n";

    private int run(String... args) {
        return FixFirst.run(args,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private static String sha256(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private static String sha256(String text) throws Exception {
        return sha256(text.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] gzip(String text) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(buffer)) {
            gz.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return buffer.toByteArray();
    }

    private JsonNode jsonReport(String... args) throws Exception {
        out.reset();
        err.reset();
        String[] all = new String[args.length + 2];
        all[0] = "--format";
        all[1] = "json";
        System.arraycopy(args, 0, all, 2, args.length);
        assertEquals(FixFirst.EXIT_OK, run(all), err.toString(StandardCharsets.UTF_8));
        return new ObjectMapper().readTree(out.toByteArray());
    }

    @Test
    void theReportHasTheHashOfEachScannerFileInTheOrderOfTheCommandLineAndOfTheKevAndEpssFiles(@TempDir Path dir)
            throws Exception {
        Path b = dir.resolve("b.sarif");
        Path a = dir.resolve("a.sarif");
        Files.writeString(b, EMPTY_SCAN.replace("Scanner A", "Scanner B"));
        Files.writeString(a, EMPTY_SCAN);
        Path kev = dir.resolve("kev.json");
        Files.writeString(kev, KEV);
        Path epss = dir.resolve("epss.csv.gz");
        Files.write(epss, gzip(EPSS));

        JsonNode inputs = jsonReport("--kev", kev.toString(), "--epss", epss.toString(),
                b.toString(), a.toString()).get("inputs");

        assertEquals(2, inputs.get("sarif").size());
        assertEquals("b.sarif", inputs.get("sarif").get(0).get("name").asText());
        assertEquals(sha256(Files.readAllBytes(b)), inputs.get("sarif").get(0).get("sha256").asText());
        assertEquals("a.sarif", inputs.get("sarif").get(1).get("name").asText());
        assertEquals(sha256(Files.readAllBytes(a)), inputs.get("sarif").get(1).get("sha256").asText());
        assertEquals(sha256(KEV), inputs.get("kev").get("sha256").asText());
        assertEquals(sha256(Files.readAllBytes(epss)), inputs.get("epss").get("sha256").asText(),
                "a compressed file is hashed as it is on disk");
    }

    @Test
    void withoutKevOrEpssFilesTheirEntriesAreNull(@TempDir Path dir) throws Exception {
        Path a = dir.resolve("a.sarif");
        Files.writeString(a, EMPTY_SCAN);

        JsonNode inputs = jsonReport(a.toString()).get("inputs");

        assertTrue(inputs.has("kev") && inputs.get("kev").isNull());
        assertTrue(inputs.has("epss") && inputs.get("epss").isNull());
    }

    @Test
    void theNameIsTheFileNameAloneAndNotTheFolder(@TempDir Path dir) throws Exception {
        Path folder = Files.createDirectories(dir.resolve("some folder").resolve("deeper"));
        Path a = folder.resolve("scan.sarif");
        Files.writeString(a, EMPTY_SCAN);

        String report = new String(jsonReport(a.toString()).toString().getBytes(StandardCharsets.UTF_8),
                StandardCharsets.UTF_8);

        assertEquals("scan.sarif",
                new ObjectMapper().readTree(report).get("inputs").get("sarif").get(0).get("name").asText());
        assertFalse(report.contains("some folder"), report);
    }

    @Test
    void lineEndingsAreHashedAsTheyAre(@TempDir Path dir) throws Exception {
        String lf = EMPTY_SCAN.replace("{\"tool\"", "\n{\"tool\"");
        String crlf = lf.replace("\n", "\r\n");
        Path withLf = dir.resolve("lf.sarif");
        Path withCrlf = dir.resolve("crlf.sarif");
        Files.writeString(withLf, lf);
        Files.writeString(withCrlf, crlf);

        JsonNode inputs = jsonReport(withLf.toString(), withCrlf.toString()).get("inputs").get("sarif");

        assertEquals(sha256(lf), inputs.get(0).get("sha256").asText());
        assertEquals(sha256(crlf), inputs.get(1).get("sha256").asText());
        assertNotEquals(inputs.get(0).get("sha256").asText(), inputs.get(1).get("sha256").asText());
    }

    @Test
    void oneChangedByteChangesTheHashOfThatFileOnly(@TempDir Path dir) throws Exception {
        Path a = dir.resolve("a.sarif");
        Path b = dir.resolve("b.sarif");
        Files.writeString(a, EMPTY_SCAN);
        Files.writeString(b, EMPTY_SCAN.replace("Scanner A", "Scanner B"));
        JsonNode before = jsonReport(a.toString(), b.toString()).get("inputs").get("sarif");

        Files.writeString(b, EMPTY_SCAN.replace("Scanner A", "Scanner C"));
        JsonNode after = jsonReport(a.toString(), b.toString()).get("inputs").get("sarif");

        assertEquals(before.get(0), after.get(0));
        assertNotEquals(before.get(1).get("sha256"), after.get(1).get("sha256"));
    }

    @Test
    void theKevAndEpssFilesAreHashedWhereTheyAreLoaded(@TempDir Path dir) throws Exception {
        Path kev = dir.resolve("kev.json");
        Files.writeString(kev, KEV + "\n");
        Path plainEpss = dir.resolve("epss.csv");
        Files.writeString(plainEpss, EPSS);
        Path gzipped = dir.resolve("epss.csv.gz");
        Files.write(gzipped, gzip(EPSS));

        assertEquals(sha256(KEV + "\n"), KevCatalog.load(kev).sha256());
        assertEquals(sha256(EPSS), EpssScores.load(plainEpss).sha256());
        assertEquals(sha256(Files.readAllBytes(gzipped)), EpssScores.load(gzipped).sha256());
        assertEquals(null, KevCatalog.empty().sha256());
        assertEquals(null, EpssScores.empty().sha256());
    }

    @Test
    void theSizeLimitStillHoldsWithHashing(@TempDir Path dir) throws Exception {
        Path kev = dir.resolve("kev.json");
        Files.writeString(kev, KEV);

        assertThrows(Exception.class, () -> KevCatalog.load(kev, 20));
    }

    @Test
    void theHashingStreamHashesWhatPassesThroughAndWhatIsDrained() throws Exception {
        byte[] data = new byte[20000];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i * 31);
        }
        HashingInputStream in = new HashingInputStream(new ByteArrayInputStream(data));
        in.read(new byte[100]);
        in.skip(50);
        in.close();

        assertEquals(sha256(data), in.drainToHex(Long.MAX_VALUE));
        assertEquals(data.length, in.count());
    }

    @Test
    void theSarifReportCarriesTheSameHashesAsTheJsonReport(@TempDir Path dir) throws Exception {
        Path a = dir.resolve("a.sarif");
        Files.writeString(a, EMPTY_SCAN);
        Path kev = dir.resolve("kev.json");
        Files.writeString(kev, KEV);
        JsonNode json = jsonReport("--kev", kev.toString(), a.toString()).get("inputs");

        out.reset();
        err.reset();
        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--kev", kev.toString(), a.toString()));
        JsonNode sarif = new ObjectMapper().readTree(out.toByteArray())
                .get("runs").get(0).get("properties").get("inputs");

        assertEquals(json, sarif);
    }

    @Test
    void anEarlierReportOfFixFirstAmongTheInputIsNotListedAsAScannerFile(@TempDir Path dir) throws Exception {
        Path a = dir.resolve("a.sarif");
        Files.writeString(a, EMPTY_SCAN);
        Path earlier = dir.resolve("earlier.sarif");
        assertEquals(FixFirst.EXIT_OK, run("--format", "sarif", "--output", earlier.toString(), a.toString()));

        JsonNode inputs = jsonReport(a.toString(), earlier.toString()).get("inputs").get("sarif");

        assertEquals(1, inputs.size());
        assertEquals("a.sarif", inputs.get(0).get("name").asText());
    }

    @Test
    void aHashThatIsNotSha256InLowerCaseHexadecimalIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> new Inputs.Sarif("a.sarif", "ABC"));
        assertThrows(IllegalArgumentException.class, () -> new Inputs.Sarif("a.sarif", null));
        assertThrows(IllegalArgumentException.class, () -> new Inputs(java.util.List.of(), "xyz", null));
        assertEquals(null, new Inputs.Sarif(null, "0".repeat(64)).name());
    }
}
