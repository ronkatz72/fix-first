package io.github.ronkatz72.fixfirst;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EditorCommandTest {

    private record Result(int exit, String out, String err) {
    }

    private static Result run(String... args) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = FixFirst.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
        return new Result(exit, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
    }

    @Test
    void writesTheFourFilesOfThePageIntoAFolderThatDoesNotExistYet(@TempDir Path temp) throws IOException {
        Path folder = temp.resolve("editor");

        Result result = run("editor", folder.toString());

        assertEquals(0, result.exit(), result.err());
        for (String name : List.of("index.html", "core.js", "app.js", "style.css")) {
            assertTrue(Files.size(folder.resolve(name)) > 0, name + " was not written or is empty");
        }
        assertTrue(result.out().contains(folder.resolve("index.html").toUri().toString()),
                "the output should say which page to open, was: " + result.out());
    }

    @Test
    void writesIntoAnEmptyFolderThatAlreadyExists(@TempDir Path temp) {
        Result result = run("editor", temp.toString());

        assertEquals(0, result.exit(), result.err());
        assertTrue(Files.exists(temp.resolve("index.html")));
    }

    @Test
    void theFilesTheHtmlPageLoadsAreTheFilesTheCommandWrites(@TempDir Path temp) throws IOException {
        run("editor", temp.resolve("editor").toString());
        String html = Files.readString(temp.resolve("editor").resolve("index.html"), StandardCharsets.UTF_8);

        List<String> loaded = new ArrayList<>();
        Matcher m = Pattern.compile("(?:src|href)=\"([^\"]+)\"").matcher(html);
        while (m.find()) {
            loaded.add(m.group(1));
        }

        assertTrue(loaded.size() >= 3, "the page should load its script and style files, found " + loaded);
        for (String name : loaded) {
            assertTrue(Files.exists(temp.resolve("editor").resolve(name)),
                    "the page loads " + name + ", but the command did not write it");
        }
    }

    @Test
    void doesNotOverwriteAFolderThatHasFilesInIt(@TempDir Path temp) throws IOException {
        Path keep = temp.resolve("notes.txt");
        Files.writeString(keep, "mine", StandardCharsets.UTF_8);

        Result result = run("editor", temp.toString());

        assertEquals(4, result.exit());
        assertTrue(result.err().contains("not empty"), result.err());
        assertEquals("mine", Files.readString(keep, StandardCharsets.UTF_8));
        assertTrue(Files.notExists(temp.resolve("index.html")), "nothing should be written into a folder with files");
    }

    @Test
    void reportsAnOutputErrorWhenTheNameIsAFile(@TempDir Path temp) throws IOException {
        Path file = temp.resolve("a-file");
        Files.writeString(file, "x", StandardCharsets.UTF_8);

        Result result = run("editor", file.toString());

        assertEquals(4, result.exit());
        assertTrue(result.err().contains("not a folder"), result.err());
    }

    @Test
    void needsExactlyOneFolderAndNoOption(@TempDir Path temp) {
        assertEquals(2, run("editor").exit());
        assertEquals(2, run("editor", "--bogus").exit(), "a lone option is not a folder name");
        assertEquals(2, run("editor", temp.resolve("a").toString(), temp.resolve("b").toString()).exit());
        Result option = run("editor", "--out", temp.resolve("a").toString());
        assertEquals(2, option.exit());
        assertTrue(option.err().contains("one folder"), option.err());
        assertTrue(Files.notExists(temp.resolve("a")), "a usage error should write nothing");
    }

    @Test
    void helpIsShownWithExitCodeZero() {
        Result result = run("editor", "--help");

        assertEquals(0, result.exit());
        assertTrue(result.out().contains("Usage: fix-first editor"), result.out());
    }

    @Test
    void aScannerFileCalledEditorCanStillBeGivenAsDotSlashEditor() {
        Result result = run("./editor");

        assertEquals(3, result.exit(), "a missing file is an input error, not the editor command: " + result.err());
    }
}
