package io.github.ronkatz72.fixfirst.intel;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KevCatalogTest {

    static Path fixture() {
        try {
            return Path.of(KevCatalogTest.class.getResource("/intel/kev.json").toURI());
        } catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void loadsRealCatalogEntries() throws Exception {
        KevCatalog kev = KevCatalog.load(fixture());

        assertEquals(2, kev.size());
        assertEquals(1, kev.skipped(), "the entry with an invalid CVE id is skipped");
        assertEquals("2026.12.08", kev.version());

        KevCatalog.Entry log4shell = kev.lookup("CVE-2021-44228").orElseThrow();
        assertEquals(LocalDate.of(2021, 12, 10), log4shell.dateAdded());
        assertEquals(LocalDate.of(2021, 12, 24), log4shell.dueDate());
        assertTrue(log4shell.ransomware());

        assertFalse(kev.lookup("CVE-2022-22965").orElseThrow().ransomware());
    }

    @Test
    void lookupIsCaseInsensitiveAndRejectsNonCves() throws Exception {
        KevCatalog kev = KevCatalog.load(fixture());

        assertTrue(kev.lookup("cve-2021-44228").isPresent());
        assertTrue(kev.lookup("CVE-2022-42889").isEmpty(), "Text4Shell is not in KEV");
        assertTrue(kev.lookup("not-a-cve").isEmpty());
        assertTrue(kev.lookup(null).isEmpty());
    }

    @Test
    void emptyCatalogHasNothing() {
        assertEquals(0, KevCatalog.empty().size());
        assertTrue(KevCatalog.empty().lookup("CVE-2021-44228").isEmpty());
    }

    @Test
    void rejectsJsonWithoutVulnerabilities(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("kev.json");
        Files.writeString(file, "{\"title\":\"not KEV\"}");
        IntelLoadException e = assertThrows(IntelLoadException.class, () -> KevCatalog.load(file));
        assertTrue(e.getMessage().contains("vulnerabilities"), e.getMessage());
    }

    @Test
    void rejectsInvalidJson(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("kev.json");
        Files.writeString(file, "{\"vulnerabilities\": [");
        assertThrows(IntelLoadException.class, () -> KevCatalog.load(file));
    }

    @Test
    void rejectsFilesOverTheSizeLimit() {
        IntelLoadException e = assertThrows(IntelLoadException.class, () -> KevCatalog.load(fixture(), 100));
        assertTrue(e.getMessage().contains("too large"), e.getMessage());
    }

    @Test
    void theSizeLimitHoldsWhileReadingNotOnlyBefore() throws Exception {
        // A valid catalog padded past Jackson's read buffer, as a file that grew after its size was checked.
        byte[] json = ("{\"vulnerabilities\":[]" + " ".repeat(100_000) + "}").getBytes(StandardCharsets.UTF_8);
        Exception e = assertThrows(Exception.class,
                () -> KevCatalog.mapper(10_000).readTree(new ByteArrayInputStream(json)));
        assertTrue(e.getMessage().contains("exceeds the maximum allowed"), e.getMessage());
        assertTrue(KevCatalog.mapper(200_000).readTree(new ByteArrayInputStream(json)).has("vulnerabilities"),
                "the same document is read under a higher limit");
    }

    @Test
    void rejectsMissingFile(@TempDir Path dir) {
        assertThrows(IntelLoadException.class, () -> KevCatalog.load(dir.resolve("missing.json")));
    }

    @Test
    void toleratesMissingOrMalformedDates(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("kev.json");
        Files.writeString(file, "{\"vulnerabilities\":[{\"cveID\":\"CVE-2020-1234\",\"dateAdded\":\"yesterday\"}]}");
        KevCatalog.Entry entry = KevCatalog.load(file).lookup("CVE-2020-1234").orElseThrow();
        assertEquals(null, entry.dateAdded());
        assertEquals(null, entry.dueDate());
        assertFalse(entry.ransomware());
    }
}
