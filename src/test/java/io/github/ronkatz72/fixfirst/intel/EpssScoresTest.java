package io.github.ronkatz72.fixfirst.intel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EpssScoresTest {

    static Path fixture() {
        try {
            return Path.of(EpssScoresTest.class.getResource("/intel/epss.csv").toURI());
        } catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Path gzip(Path source, Path target) throws IOException {
        try (OutputStream out = new GZIPOutputStream(Files.newOutputStream(target))) {
            Files.copy(source, out);
        }
        return target;
    }

    @Test
    void loadsScoresAndScoreDate() throws Exception {
        EpssScores epss = EpssScores.load(fixture());

        assertEquals(4, epss.size());
        assertEquals("2026-12-08", epss.scoreDate(), "date part of score_date in the comment line");
        EpssScores.Score score = epss.lookup("CVE-2021-44228").orElseThrow();
        assertEquals(0.94358, score.epss());
        assertEquals(0.99963, score.percentile());
    }

    @Test
    void skipsMalformedRows() throws Exception {
        EpssScores epss = EpssScores.load(fixture());

        assertEquals(3, epss.skipped(), "score above 1, invalid CVE id, empty score");
        assertTrue(epss.lookup("CVE-2099-0001").isEmpty());
        assertTrue(epss.lookup("CVE-2099-0002").isEmpty());
    }

    @Test
    void readsGzippedFiles(@TempDir Path dir) throws Exception {
        EpssScores epss = EpssScores.load(gzip(fixture(), dir.resolve("epss.csv.gz")));
        assertEquals(4, epss.size());
        assertEquals("2026-12-08", epss.scoreDate());
    }

    @Test
    void findsColumnsByName(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, "date,percentile,EPSS,CVE\n2026-12-08,0.5,0.25,cve-2020-1234\n");
        EpssScores.Score score = EpssScores.load(file).lookup("CVE-2020-1234").orElseThrow();
        assertEquals(0.25, score.epss());
        assertEquals(0.5, score.percentile());
    }

    @Test
    void percentileIsOptional(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, "cve,epss\nCVE-2020-1234,0.25\n");
        assertNull(EpssScores.load(file).lookup("CVE-2020-1234").orElseThrow().percentile());
    }

    @Test
    void rejectsFileWithoutHeader(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, "#only a comment\n");
        IntelLoadException e = assertThrows(IntelLoadException.class, () -> EpssScores.load(file));
        assertTrue(e.getMessage().contains("no header"), e.getMessage());
    }

    @Test
    void rejectsFileWithWrongColumns(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, "name,value\nfoo,1\n");
        assertThrows(IntelLoadException.class, () -> EpssScores.load(file));
    }

    @Test
    void rejectsCorruptGzip(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("epss.csv.gz");
        Files.write(file, new byte[] {0x1f, (byte) 0x8b, 1, 2, 3, 4});
        assertThrows(IntelLoadException.class, () -> EpssScores.load(file));
    }

    @Test
    void stopsAtTheDecompressedSizeLimit(@TempDir Path dir) throws IOException {
        // About 2 MB of text compresses to a few KB: a small decompression bomb.
        Path plain = dir.resolve("big.csv");
        StringBuilder rows = new StringBuilder("cve,epss\n");
        while (rows.length() < 2_000_000) {
            rows.append("CVE-2020-1234,0.1\n");
        }
        Files.writeString(plain, rows, StandardCharsets.UTF_8);
        Path compressed = gzip(plain, dir.resolve("big.csv.gz"));
        long compressedSize = Files.size(compressed);
        assertTrue(compressedSize < 100_000, "test setup: the file should compress well, was " + compressedSize);

        IntelLoadException e = assertThrows(IntelLoadException.class,
                () -> EpssScores.load(compressed, 1_000_000));
        assertTrue(e.getMessage().contains("exceeds"), e.getMessage());
    }

    @Test
    void refusesALineLongerThanTheLimitWithoutReadingAllOfIt(@TempDir Path dir) throws IOException {
        // 5 MB with no line break, a few KB compressed: one huge string if lines were unbounded.
        Path plain = dir.resolve("one-line.csv");
        Files.writeString(plain, "x".repeat(5_000_000), StandardCharsets.UTF_8);
        Path compressed = gzip(plain, dir.resolve("one-line.csv.gz"));

        IntelLoadException e = assertThrows(IntelLoadException.class, () -> EpssScores.load(compressed));
        assertTrue(e.getMessage().contains("line 1 is longer than 1024 characters"), e.getMessage());
    }

    @Test
    void namesTheLineThatIsTooLong(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, "cve,epss\nCVE-2021-44228," + "9".repeat(2_000) + "\n", StandardCharsets.UTF_8);
        IntelLoadException e = assertThrows(IntelLoadException.class, () -> EpssScores.load(file));
        assertTrue(e.getMessage().contains("line 2 is longer"), e.getMessage());
    }

    @Test
    void readsWindowsLineEndsALastLineWithoutABreakAndALineAtTheLimit(@TempDir Path dir) throws Exception {
        String atLimit = "#" + "x".repeat(EpssScores.MAX_LINE_CHARS - 1);
        Path file = dir.resolve("epss.csv");
        Files.writeString(file, atLimit + "\r\ncve,epss,percentile\r\nCVE-2021-44228,0.9,0.99\r\n"
                + "CVE-2022-22965,0.5,0.9", StandardCharsets.UTF_8);
        EpssScores scores = EpssScores.load(file);
        assertEquals(2, scores.size());
        assertEquals(0.99, scores.lookup("CVE-2021-44228").orElseThrow().percentile());
        assertEquals(0.5, scores.lookup("CVE-2022-22965").orElseThrow().epss());
        assertEquals(0, scores.skipped());
    }

    @Test
    void rejectsFilesOverTheSizeLimit() {
        assertThrows(IntelLoadException.class, () -> EpssScores.load(fixture(), 10));
    }
}
