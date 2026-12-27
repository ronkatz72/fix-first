package io.github.ronkatz72.fixfirst.sarif;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** The hash of a scanner file is of everything the parser was given. The inputs here are invented. */
class SarifParserHashTest {

    private static final String EMPTY_SCAN =
            "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"Scanner A\",\"rules\":[]}},\"results\":[]}]}";

    private static String sha256(String text) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8)));
    }

    private static SarifParser.Parsed parse(String text) throws Exception {
        return new SarifParser().parseStream(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), "test");
    }

    @Test
    void bytesAfterTheEndOfTheJsonDocumentAreHashedToo() throws Exception {
        String withTrailingBlanks = EMPTY_SCAN + "\n\n   \n";

        assertEquals(sha256(EMPTY_SCAN), parse(EMPTY_SCAN).sha256());
        assertEquals(sha256(withTrailingBlanks), parse(withTrailingBlanks).sha256());
    }

    @Test
    void aStreamThatOnlyGrowsPastTheLimitAfterTheDocumentEndedIsRefused() {
        String padded = EMPTY_SCAN + " ".repeat(5_000);

        org.junit.jupiter.api.Assertions.assertThrows(SarifParseException.class,
                () -> new SarifParser(1_000).parseStream(
                        new ByteArrayInputStream(padded.getBytes(StandardCharsets.UTF_8)), "test"));
    }
}
