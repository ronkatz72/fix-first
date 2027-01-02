package io.github.ronkatz72.fixfirst.exceptions;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The files of {@code src/test/resources/exceptions-corpus} are read by this test and by the test
 * of the exceptions editor (tools/exceptions-editor/core.test.js), so that the page and fix-first
 * cannot drift apart on what a file may hold. A name that starts with {@code ok-} is a file that
 * is accepted, one that starts with {@code bad-} is one that is refused.
 */
class ExceptionsCorpusTest {

    private static final Path CORPUS = Path.of("src", "test", "resources", "exceptions-corpus");

    private static List<Path> files() throws IOException {
        try (Stream<Path> all = Files.list(CORPUS)) {
            return all.filter(p -> p.getFileName().toString().endsWith(".json")).sorted().toList();
        }
    }

    @Test
    void theCorpusIsThere() throws Exception {
        assertTrue(files().size() >= 20, "the corpus has files to read");
    }

    @Test
    void everyFileOfTheCorpusIsAcceptedOrRefusedAsItsNameSays() throws Exception {
        for (Path file : files()) {
            String name = file.getFileName().toString();
            if (name.startsWith("ok-")) {
                ExceptionsFile.load(file);
            } else {
                assertTrue(name.startsWith("bad-"), name + " starts with ok- or bad-");
                assertThrows(ExceptionsLoadException.class, () -> ExceptionsFile.load(file), name);
            }
        }
    }

    @Test
    void aValueOfOnlyInvisibleCharactersIsBlankAndOneWithAnyOtherIsNot() {
        assertTrue(ExceptionsFile.isBlank("\u200b \u202e\u00a0"));
        assertTrue(ExceptionsFile.isBlank("\u2800\u3164\uffa0"));
        assertFalse(ExceptionsFile.isBlank("\u200bx\u200b"));
        assertFalse(ExceptionsFile.isBlank("a"));
    }
}
