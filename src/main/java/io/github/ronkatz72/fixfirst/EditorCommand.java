package io.github.ronkatz72.fixfirst;

import io.github.ronkatz72.fixfirst.report.TextReport;

import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.List;

/**
 * {@code fix-first editor DIR}: writes the exceptions editor, the four files of
 * {@code tools/exceptions-editor}, into a folder, so the page comes with the jar and needs no clone of
 * the repository. The page is then opened from disk; the command starts no server and opens no browser.
 */
final class EditorCommand {

    static final String USAGE = """
            Usage: fix-first editor <folder>

            Writes the exceptions editor into <folder>: index.html, core.js, app.js and style.css.
            The folder must not exist yet, or be empty. Then open <folder>/index.html from disk
            in Chrome or Edge; there the page can also save the file it opened.

            The page runs in the browser and makes no network requests. This command starts no
            server and opens no browser.

            Options:
              -h, --help             Show this help and exit.

            Exit codes: 0 the files were written, 2 usage error, 4 the files could not be written.
            """;

    /** The files of the page, in the folder {@code exceptions-editor} of the jar. */
    static final List<String> FILES = List.of("index.html", "core.js", "app.js", "style.css");

    private static final String RESOURCE_DIR = "/exceptions-editor/";

    private EditorCommand() {
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 1 && ("-h".equals(args[0]) || "--help".equals(args[0]))) {
            out.print(USAGE);
            return FixFirst.EXIT_OK;
        }
        if (args.length != 1 || args[0].startsWith("-")) {
            err.println("error: fix-first editor needs one folder to write the editor into");
            err.print(USAGE);
            return FixFirst.EXIT_USAGE;
        }
        Path folder;
        try {
            folder = Path.of(args[0]).toAbsolutePath().normalize();
        } catch (RuntimeException e) {
            err.println("error: not a usable folder name: " + TextReport.clean(args[0]));
            return FixFirst.EXIT_USAGE;
        }
        try {
            if (Files.exists(folder)) {
                if (!Files.isDirectory(folder)) {
                    return outputError(err, folder + " exists and is not a folder");
                }
                try (DirectoryStream<Path> entries = Files.newDirectoryStream(folder)) {
                    if (entries.iterator().hasNext()) {
                        return outputError(err, folder + " is not empty, and fix-first does not overwrite files."
                                + " Give a folder that does not exist yet, or an empty one.");
                    }
                }
            } else {
                Files.createDirectories(folder);
            }
            for (String name : FILES) {
                try (InputStream in = EditorCommand.class.getResourceAsStream(RESOURCE_DIR + name)) {
                    if (in == null) {
                        return outputError(err, "this jar does not contain the editor file " + name);
                    }
                    Files.copy(in, folder.resolve(name), StandardCopyOption.REPLACE_EXISTING);
                }
            }
        } catch (IOException | RuntimeException e) {
            return outputError(err, "could not write the editor into " + folder + ": " + e.getMessage());
        }
        Path page = folder.resolve("index.html");
        out.println("Wrote " + FILES.size() + " files to " + TextReport.clean(folder.toString()));
        out.println("Open this page in Chrome or Edge: " + TextReport.clean(page.toUri().toString()));
        return FixFirst.EXIT_OK;
    }

    private static int outputError(PrintStream err, String message) {
        err.println("error: " + TextReport.clean(message));
        return FixFirst.EXIT_OUTPUT_ERROR;
    }
}
