package io.github.ronkatz72.fixfirst.exceptions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.LocalDate;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExceptionsFileTest {

    private static final String FINGERPRINT = "a".repeat(64);

    @TempDir
    Path dir;

    private Path write(String json) throws Exception {
        Path file = dir.resolve("exceptions.json");
        Files.writeString(file, json, StandardCharsets.UTF_8);
        return file;
    }

    private String messageOf(String json) throws Exception {
        return assertThrows(ExceptionsLoadException.class, () -> ExceptionsFile.load(write(json))).getMessage();
    }

    private static String entry(String matcher) {
        return "{" + matcher + ", \"reason\": \"Not reachable.\", \"approvedBy\": \"A. Name\","
                + " \"expires\": \"2027-03-31\"}";
    }

    @Test
    void aDependencyEntryIsReadWithAllItsFields() throws Exception {
        ExceptionsFile file = ExceptionsFile.load(write("""
                {"exceptions": [{
                  "cve": "cve-2021-44228",
                  "package": "org.apache.logging.log4j:log4j-core",
                  "version": "2.14.1",
                  "reason": "Not reachable, the lookup is disabled.",
                  "approvedBy": "A. Name",
                  "expires": "2027-03-31",
                  "ticket": "SEC-123"
                }]}
                """));
        ExceptionEntry e = file.entries().get(0);
        assertEquals("CVE-2021-44228", e.cve(), "the CVE is written in upper case");
        assertEquals("org.apache.logging.log4j:log4j-core", e.pkg());
        assertEquals("2.14.1", e.version());
        assertEquals(LocalDate.of(2027, 3, 31), e.expires());
        assertEquals("SEC-123", e.ticket());
        assertEquals("A. Name", e.approvedBy());
    }

    @Test
    void aCodeEntryNeedsARuleAndAPathAndThePathIsWrittenTheWayManifestPathsAre() throws Exception {
        ExceptionsFile file = ExceptionsFile.load(write(
                "{\"exceptions\": [" + entry("\"rule\": \"sqli\", \"path\": \".\\\\src\\\\Orders.java\"") + "]}"));
        assertEquals("src/Orders.java", file.entries().get(0).path());
        assertNull(file.entries().get(0).ticket(), "the ticket is optional");
        assertTrue(messageOf("{\"exceptions\": [" + entry("\"rule\": \"sqli\"") + "]}")
                .contains("\"rule\" and \"path\" go together"));
        assertTrue(messageOf("{\"exceptions\": [" + entry("\"path\": \"src/A.java\"") + "]}")
                .contains("\"rule\" and \"path\" go together"));
    }

    @Test
    void aFingerprintAloneIsEnoughAndMustBeA64CharacterLowerCaseHexValue() throws Exception {
        ExceptionsFile file = ExceptionsFile.load(write(
                "{\"exceptions\": [" + entry("\"fingerprint\": \"" + FINGERPRINT + "\"") + "]}"));
        assertEquals(FINGERPRINT, file.entries().get(0).fingerprint());
        assertTrue(messageOf("{\"exceptions\": [" + entry("\"fingerprint\": \"ABC\"") + "]}")
                .contains("\"fingerprint\" must be 64 lower case hexadecimal characters"));
    }

    @Test
    void aCveWithoutAPackageIsRejectedUnlessThePackageIsWrittenOutAsAStar() throws Exception {
        String message = messageOf("{\"exceptions\": [" + entry("\"cve\": \"CVE-2021-44228\"") + "]}");
        assertTrue(message.contains("a \"cve\" needs a \"package\""), message);
        assertTrue(message.contains("\"package\": \"*\""), message);
        ExceptionsFile file = ExceptionsFile.load(write(
                "{\"exceptions\": [" + entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\"") + "]}"));
        assertEquals("*", file.entries().get(0).pkg());
    }

    @Test
    void aPackageWithoutACveAndAVersionWithoutAPackageAreRejected() throws Exception {
        assertTrue(messageOf("{\"exceptions\": [" + entry("\"package\": \"g:a\"") + "]}")
                .contains("a \"package\" needs a \"cve\""));
        assertTrue(messageOf("{\"exceptions\": [" + entry("\"cve\": \"CVE-2021-44228\", \"package\": \"*\","
                + " \"version\": \"1.0\"") + "]}").contains("a \"version\" needs the \"package\" it belongs to"));
        assertTrue(messageOf("{\"exceptions\": [" + entry("\"version\": \"1.0\"") + "]}")
                .contains("a \"version\" needs the \"package\" it belongs to"));
    }

    @Test
    void anEntryWithNoWayToFindItsFindingIsRejected() throws Exception {
        String message = messageOf("{\"exceptions\": [" + entry("\"ticket\": \"SEC-1\"") + "]}");
        assertTrue(message.contains("needs a way to find its finding"), message);
    }

    @Test
    void anUnknownKeyIsAnErrorSoAMisspelledExpiresCannotMakeAnExceptionThatNeverEnds() throws Exception {
        String message = messageOf("""
                {"exceptions": [{"cve": "CVE-2021-44228", "package": "*", "reason": "r", "approvedBy": "a",
                  "expires": "2027-03-31", "expire": "2020-01-01"}]}
                """);
        assertTrue(message.contains("exception 1: has an unknown key \"expire\""), message);
        assertTrue(messageOf("{\"exceptions\": [], \"extra\": []}").contains("unknown key \"extra\" at the top"));
    }

    @Test
    void reasonApproverAndExpiryAreRequiredAndMayNotBeBlank() throws Exception {
        for (String missing : new String[] {"reason", "approvedBy", "expires"}) {
            String json = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"*\","
                    + " \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"}]}";
            String without = json.replaceAll("\"" + missing + "\": \"[^\"]*\",? ?", "").replace(", }", " }");
            assertTrue(messageOf(without).contains("has no \"" + missing + "\""), missing + ": " + messageOf(without));
        }
        assertTrue(messageOf("{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"*\","
                + " \"reason\": \"   \", \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"}]}")
                .contains("\"reason\" is empty"));
    }

    @Test
    void theExpiryMustBeARealDateWrittenAsYearMonthDay() throws Exception {
        for (String bad : new String[] {"2027-02-30", "31-03-2027", "2027-3-31", "2027-03-31T00:00:00Z", "soon", "2027"}) {
            String json = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"*\","
                    + " \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"" + bad + "\"}]}";
            assertTrue(messageOf(json).contains("\"expires\" must be a date such as 2027-03-31, was: " + bad), bad);
        }
    }

    @Test
    void everyValueMustBeAStringSoAVersionLike1Point10IsNotTurnedInto1Point1() throws Exception {
        String message = messageOf("{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"g:a\","
                + " \"version\": 1.10, \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2027-03-31\"}]}");
        assertTrue(message.contains("\"version\" must be a string, in quotes"), message);
        ExceptionsFile file = ExceptionsFile.load(write("{\"exceptions\": [{\"cve\": \"CVE-2021-44228\","
                + " \"package\": \"g:a\", \"version\": \"1.10\", \"reason\": \"r\", \"approvedBy\": \"a\","
                + " \"expires\": \"2027-03-31\"}]}"));
        assertEquals("1.10", file.entries().get(0).version());
        assertTrue(messageOf("{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"*\", \"reason\": \"r\","
                + " \"approvedBy\": \"a\", \"expires\": 20270331}]}").contains("\"expires\" must be a string"));
    }

    @Test
    void aKeyGivenTwiceInOneEntryIsAnErrorBecauseTheParserWouldPickOne() throws Exception {
        String message = messageOf("{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"*\","
                + " \"reason\": \"r\", \"approvedBy\": \"a\", \"expires\": \"2020-01-01\", \"expires\": \"2099-01-01\"}]}");
        assertTrue(message.contains("not valid JSON") && message.contains("Duplicate field"), message);
    }

    @Test
    void everyEntryThatCannotBeUsedIsNamedInOneMessageUpToALimit() throws Exception {
        StringBuilder json = new StringBuilder("{\"exceptions\": [");
        for (int i = 0; i < 12; i++) {
            json.append(i == 0 ? "" : ",").append("{\"cve\": \"CVE-2021-44228\"}");
        }
        String message = messageOf(json.append("]}").toString());
        assertTrue(message.contains("exception 1: ") && message.contains("exception 10: "), message);
        assertTrue(!message.contains("exception 11: ") && message.endsWith("; and 2 more"), message);
    }

    @Test
    void aFileThatIsNotAnObjectWithAListOrNotJsonIsRejectedWithAClearMessage() throws Exception {
        assertTrue(messageOf("[]").contains("must be a JSON object with an \"exceptions\" list"));
        assertTrue(messageOf("{}").contains("must have an \"exceptions\" list"));
        assertTrue(messageOf("{\"exceptions\": {}}").contains("must have an \"exceptions\" list"));
        assertTrue(messageOf("{\"exceptions\": [1]}").contains("exception 1: is not an object"));
        assertTrue(messageOf("exceptions:\n  - cve: x\n").contains("is not valid JSON"));
        assertTrue(messageOf("{\"exceptions\": []} {}").contains("is not valid JSON"));
        assertTrue(messageOf("").contains("must be a JSON object") || messageOf("").contains("not valid JSON"));
    }

    @Test
    void aMissingFileAndADirectoryAreRejected() {
        Path missing = dir.resolve("none.json");
        assertTrue(assertThrows(ExceptionsLoadException.class, () -> ExceptionsFile.load(missing))
                .getMessage().contains("not a regular file"));
        assertTrue(assertThrows(ExceptionsLoadException.class, () -> ExceptionsFile.load(dir))
                .getMessage().contains("not a regular file"));
    }

    @Test
    void anEmptyListIsAValidFileWithNoExceptions() throws Exception {
        assertTrue(ExceptionsFile.load(write("{\"exceptions\": []}")).entries().isEmpty());
    }

    @Test
    void aFileOverTheSizeLimitIsRejectedBeforeItIsRead() throws Exception {
        Path big = dir.resolve("big.json");
        Files.write(big, new byte[(int) ExceptionsFile.MAX_BYTES + 1]);
        assertTrue(assertThrows(ExceptionsLoadException.class, () -> ExceptionsFile.load(big))
                .getMessage().contains("too large"));
    }

    @Test
    void aTextOverTheLengthLimitIsRejected() throws Exception {
        String json = "{\"exceptions\": [{\"cve\": \"CVE-2021-44228\", \"package\": \"*\", \"reason\": \""
                + "x".repeat(ExceptionsFile.MAX_TEXT_LENGTH + 1) + "\", \"approvedBy\": \"a\","
                + " \"expires\": \"2027-03-31\"}]}";
        assertTrue(messageOf(json).contains("\"reason\" is longer than"));
    }

    @Test
    void theHashIsOfTheBytesOnDiskIncludingLineEndings() throws Exception {
        String crlf = "{\"exceptions\":\r\n []}\r\n";
        Path file = write(crlf);
        String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(crlf.getBytes(StandardCharsets.UTF_8)));
        assertEquals(expected, ExceptionsFile.load(file).sha256());
    }

    @Test
    void controlCharactersInANameFromTheFileDoNotReachTheMessage() throws Exception {
        String message = messageOf("{\"exceptions\": [{\"bad\\u001b[31mkey\": \"x\"}]}");
        assertTrue(!message.contains("\u001b"), message);
    }
}
