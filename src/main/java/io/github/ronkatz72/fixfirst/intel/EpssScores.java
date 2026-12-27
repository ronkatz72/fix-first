package io.github.ronkatz72.fixfirst.intel;

import io.github.ronkatz72.fixfirst.model.HashingInputStream;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipException;

/**
 * EPSS (Exploit Prediction Scoring System) scores published daily by FIRST: the probability
 * that a CVE is exploited in the wild in the next 30 days.
 *
 * <p>Download: {@code https://epss.empiricalsecurity.com/epss_scores-current.csv.gz}. The file
 * may be read compressed or uncompressed. Its format is a comment line starting with {@code #}
 * (model version and score date), a header line, then one row per CVE:
 * <pre>
 * #model_version:...,score_date:2026-12-08T00:00:00Z
 * cve,epss,percentile
 * CVE-2021-44228,0.94358,0.99963
 * </pre>
 * Columns are found by name, so extra or reordered columns are fine.
 *
 * <p>Treated as untrusted input: both the file and the decompressed data are size-capped (a
 * small gzip file can expand to gigabytes), malformed rows are skipped and counted, and a file
 * without a usable header is rejected.
 */
public final class EpssScores {

    /** The real file has about 300,000 rows, around 10 MB uncompressed. */
    public static final long DEFAULT_MAX_BYTES = 256L * 1024 * 1024;

    /**
     * Longest line read. A real row is about 35 characters and the comment line about 60;
     * without a limit, a file with no line breaks would be held in memory as one string.
     */
    static final int MAX_LINE_CHARS = 1024;

    private static final EpssScores EMPTY = new EpssScores(Map.of(), "", 0, null);

    /**
     * @param epss       probability of exploitation in the next 30 days, 0.0 - 1.0
     * @param percentile share of scored CVEs with the same or a lower score, 0.0 - 1.0, or null
     */
    public record Score(double epss, Double percentile) {
    }

    private final Map<String, Score> scores;
    private final String scoreDate;
    private final int skipped;
    private final String sha256;

    private EpssScores(Map<String, Score> scores, String scoreDate, int skipped, String sha256) {
        this.scores = Map.copyOf(scores);
        this.scoreDate = scoreDate;
        this.skipped = skipped;
        this.sha256 = sha256;
    }

    /**
     * The SHA-256 of the file these scores were read from, as it is on disk (a gzip file is
     * hashed compressed), in lower case hexadecimal; null for scores that were not read from a file.
     */
    public String sha256() {
        return sha256;
    }

    private EpssScores withSha256(String hash) {
        return new EpssScores(scores, scoreDate, skipped, hash);
    }

    /** No scores, for runs without EPSS data. */
    /**
     * Formats an EPSS probability with three decimals, for reports and reasons. Values that
     * would round to 1.000 or 0.000 without being exactly 1 or 0 are shown as "&gt;0.999" and
     * "&lt;0.001": EPSS is a probability, and "1.000" would read as certainty.
     */
    public static String format(double epss) {
        if (epss > 0.999 && epss < 1.0) {
            return ">0.999";
        }
        if (epss > 0.0 && epss < 0.001) {
            return "<0.001";
        }
        return String.format(Locale.ROOT, "%.3f", epss);
    }

    public static EpssScores empty() {
        return EMPTY;
    }

    public static EpssScores load(Path file) throws IntelLoadException {
        return load(file, DEFAULT_MAX_BYTES);
    }

    /**
     * @param maxBytes limit for both the file on disk and the decompressed content
     */
    public static EpssScores load(Path file, long maxBytes) throws IntelLoadException {
        try {
            if (!Files.isRegularFile(file)) {
                throw new IntelLoadException("Not a regular file: " + file);
            }
            long size = Files.size(file);
            if (size > maxBytes) {
                throw new IntelLoadException(
                        "EPSS file too large (" + size + " bytes, limit " + maxBytes + "): " + file);
            }
            try (InputStream onDisk = Files.newInputStream(file)) {
                // Hashed before any decompression, so the hash is of the file as it is on disk.
                HashingInputStream hashed = new HashingInputStream(onDisk);
                EpssScores parsed;
                try (InputStream raw = new BufferedInputStream(hashed)) {
                    InputStream content = isGzip(raw) ? new GZIPInputStream(raw) : raw;
                    try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                            new LimitedInputStream(content, maxBytes, file), StandardCharsets.UTF_8))) {
                        parsed = parse(reader, file);
                    }
                }
                // What the parser did not need (the end of a gzip file, a trailing newline) is
                // part of the file too.
                String hash = hashed.drainToHex(maxBytes);
                if (hashed.count() > maxBytes) {
                    throw new IntelLoadException("EPSS file too large (more than " + maxBytes + " bytes): " + file);
                }
                return parsed.withSha256(hash);
            }
        } catch (ZipException e) {
            throw new IntelLoadException(file + " is not a valid gzip file: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new IntelLoadException("Cannot read " + file + ": " + e.getMessage(), e);
        }
    }

    private static EpssScores parse(BufferedReader reader, Path file) throws IOException, IntelLoadException {
        String scoreDate = "";
        int cveColumn = -1;
        int epssColumn = -1;
        int percentileColumn = -1;
        Map<String, Score> scores = new HashMap<>();
        int skipped = 0;

        LineReader lines = new LineReader(reader, MAX_LINE_CHARS, file);
        String line;
        while ((line = lines.next()) != null) {
            if (line.isBlank()) {
                continue;
            }
            if (line.startsWith("#")) {
                scoreDate = commentValue(line, "score_date", scoreDate);
                continue;
            }
            String[] cells = line.split(",", -1);
            if (cveColumn < 0) {
                List<String> header = List.of(cells).stream()
                        .map(cell -> cell.strip().toLowerCase(Locale.ROOT))
                        .toList();
                cveColumn = header.indexOf("cve");
                epssColumn = header.indexOf("epss");
                percentileColumn = header.indexOf("percentile");
                if (cveColumn < 0 || epssColumn < 0) {
                    throw new IntelLoadException(
                            file + " is not an EPSS file (expected a header with \"cve\" and \"epss\" columns)");
                }
                continue;
            }

            String cve = cell(cells, cveColumn) == null ? null : Cves.normalize(cell(cells, cveColumn));
            Double epss = probability(cell(cells, epssColumn));
            if (cve == null || epss == null) {
                skipped++;
                continue;
            }
            scores.put(cve, new Score(epss, probability(cell(cells, percentileColumn))));
        }

        if (cveColumn < 0) {
            throw new IntelLoadException(file + " is not an EPSS file (no header line)");
        }
        return new EpssScores(scores, scoreDate, skipped, null);
    }

    public Optional<Score> lookup(String cve) {
        String id = Cves.normalize(cve);
        return id == null ? Optional.empty() : Optional.ofNullable(scores.get(id));
    }

    public int size() {
        return scores.size();
    }

    /** The score date from the file's comment line, for example "2026-12-08"; empty if absent. */
    public String scoreDate() {
        return scoreDate;
    }

    /** Rows ignored because the CVE id or the score was malformed. */
    public int skipped() {
        return skipped;
    }

    private static String cell(String[] cells, int column) {
        return column >= 0 && column < cells.length ? cells[column].strip() : null;
    }

    /** A number between 0 and 1, or null. NaN fails both comparisons and is rejected. */
    private static Double probability(String text) {
        if (text == null || text.isEmpty()) {
            return null;
        }
        try {
            double value = Double.parseDouble(text);
            return value >= 0.0 && value <= 1.0 ? value : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Reads "key:value" from a comment line such as
     * {@code #model_version:v2025.03.14,score_date:2026-12-08T00:00:00Z}. Only the date part of
     * the score date is kept.
     */
    private static String commentValue(String line, String key, String fallback) {
        for (String part : line.substring(1).split(",")) {
            int colon = part.indexOf(':');
            if (colon > 0 && part.substring(0, colon).strip().equalsIgnoreCase(key)) {
                String value = part.substring(colon + 1).strip();
                int time = value.indexOf('T');
                value = time > 0 ? value.substring(0, time) : value;
                return value.matches("\\d{4}-\\d{2}-\\d{2}") ? value : fallback;
            }
        }
        return fallback;
    }

    private static boolean isGzip(InputStream in) throws IOException {
        in.mark(2);
        int first = in.read();
        int second = in.read();
        in.reset();
        return first == 0x1f && second == 0x8b;
    }

    /**
     * Reads lines ended by "\n" or "\r\n", like {@link BufferedReader#readLine()}, but fails on
     * a line longer than the limit instead of collecting it: memory stays bounded by the limit,
     * whatever the input. A lone "\r" is not a line end; EPSS files never use it.
     */
    private static final class LineReader {
        private final Reader in;
        private final int max;
        private final Path file;
        private final StringBuilder line = new StringBuilder(64);
        private final char[] buffer = new char[8192];
        private int position;
        private int filled;
        private int number;

        LineReader(Reader in, int max, Path file) {
            this.in = in;
            this.max = max;
            this.file = file;
        }

        /** The next line without its end, or null at the end of the input. */
        String next() throws IOException, IntelLoadException {
            line.setLength(0);
            while (true) {
                if (position == filled) {
                    filled = in.read(buffer, 0, buffer.length);
                    position = 0;
                    if (filled <= 0) {
                        filled = 0;
                        return line.length() == 0 ? null : finish();
                    }
                }
                int start = position;
                while (position < filled && buffer[position] != '\n') {
                    position++;
                }
                // One character past the limit may be kept: a line at the limit plus its "\r".
                if (line.length() + (position - start) > max + 1) {
                    throw tooLong(number + 1);
                }
                line.append(buffer, start, position - start);
                if (position < filled) {
                    position++;
                    return finish();
                }
            }
        }

        private String finish() throws IntelLoadException {
            number++;
            int end = line.length();
            if (end > 0 && line.charAt(end - 1) == '\r') {
                end--;
            }
            if (end > max) {
                throw tooLong(number);
            }
            return line.substring(0, end);
        }

        private IntelLoadException tooLong(int lineNumber) {
            return new IntelLoadException(file + " is not an EPSS file: line " + lineNumber
                    + " is longer than " + max + " characters");
        }
    }

    /**
     * Fails once more than {@code limit} bytes have been read. Protects against decompression
     * bombs: a gzip file of a few kilobytes can expand to gigabytes.
     */
    private static final class LimitedInputStream extends FilterInputStream {
        private final long limit;
        private final Path file;
        private long count;

        LimitedInputStream(InputStream in, long limit, Path file) {
            super(in);
            this.limit = limit;
            this.file = file;
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            if (b >= 0) {
                count(1);
            }
            return b;
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            int n = super.read(buffer, offset, length);
            if (n > 0) {
                count(n);
            }
            return n;
        }

        private void count(long n) throws IOException {
            count += n;
            if (count > limit) {
                throw new IOException("content of " + file + " exceeds " + limit + " bytes");
            }
        }
    }
}
