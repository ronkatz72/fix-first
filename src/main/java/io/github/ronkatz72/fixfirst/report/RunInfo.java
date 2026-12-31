package io.github.ronkatz72.fixfirst.report;

import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Where a report came from, as given by whoever runs fix-first: when the scan ran, which CI run
 * made it, and which commit was scanned. fix-first never makes these up. It does not read the
 * clock, so the same input and the same options give the same report, byte for byte.
 *
 * <p>Each value is optional and is null when it was not given. A report only has this part when
 * at least one value was given.
 *
 * @param date   when the scan ran: an ISO 8601 date ({@code 2026-12-26}) or a UTC instant
 *               ({@code 2026-12-26T03:00:00Z}), kept as it was given
 * @param id     an identifier of the run, such as the CI run id
 * @param commit the commit that was scanned, in lower case hexadecimal, 40 characters (SHA-1) or
 *               64 (SHA-256)
 */
public record RunInfo(String date, String id, String commit) {

    /** The longest run id. */
    public static final int MAX_ID_LENGTH = 64;

    private static final Pattern ID = Pattern.compile("[A-Za-z0-9._:/-]{1," + MAX_ID_LENGTH + "}");
    private static final Pattern COMMIT = Pattern.compile("([0-9a-f]{40}|[0-9a-f]{64})");
    /** The shape only; {@link LocalDate} and {@link Instant} then decide whether it is a real date. */
    private static final Pattern DATE = Pattern.compile("\\d{4}-\\d{2}-\\d{2}");
    private static final Pattern INSTANT = Pattern.compile("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(\\.\\d{1,9})?Z");

    /** How many characters of the commit the text and Markdown reports show. */
    private static final int SHORT_COMMIT = 12;

    public RunInfo {
        date = date == null ? null : checkedDate(date);
        id = id == null ? null : checkedId(id);
        commit = commit == null ? null : checkedCommit(commit);
    }

    /**
     * The run information, or null when no value was given.
     *
     * @throws IllegalArgumentException with a message that names the option, when a value is not valid
     */
    public static RunInfo ofOrNull(String date, String id, String commit) {
        if (date == null && id == null && commit == null) {
            return null;
        }
        return new RunInfo(date, id, commit);
    }

    /**
     * The date as a full UTC instant: a date alone is taken as the start of that day.
     */
    public String instant() {
        if (date == null) {
            return null;
        }
        return DATE.matcher(date).matches() ? date + "T00:00:00Z" : date;
    }

    /**
     * The day of the run as a date, in UTC: the date as given, or the date part of the instant.
     * Null when there is no date.
     */
    public LocalDate day() {
        return date == null ? null : LocalDate.parse(date.substring(0, 10));
    }

    /** The commit shortened for people. Null when there is no commit. */
    public String shortCommit() {
        return commit == null ? null : commit.substring(0, SHORT_COMMIT);
    }

    /**
     * The values given, for the summary of the text and Markdown reports: {@code date 2026-12-26},
     * {@code id 123-1}, {@code commit 3bc246f2fc5c}. The commit is shortened, in the JSON report
     * it is whole.
     */
    List<String> parts() {
        List<String> parts = new ArrayList<>();
        if (date != null) {
            parts.add("date " + date);
        }
        if (id != null) {
            parts.add("id " + id);
        }
        if (commit != null) {
            parts.add("commit " + shortCommit());
        }
        return parts;
    }

    private static String checkedDate(String value) {
        try {
            if (DATE.matcher(value).matches()) {
                LocalDate.parse(value);
                return value;
            }
            if (INSTANT.matcher(value).matches()) {
                Instant.parse(value);
                return value;
            }
        } catch (DateTimeParseException e) {
            // Fall through to the message: the shape was right but there is no such date.
        }
        throw new IllegalArgumentException("--run-date must be a date such as 2026-12-26 or a UTC time such as"
                + " 2026-12-26T03:00:00Z, was: " + value);
    }

    private static String checkedId(String value) {
        if (!ID.matcher(value).matches()) {
            throw new IllegalArgumentException("--run-id must be 1 to " + MAX_ID_LENGTH
                    + " characters: letters, digits and . _ - : /, was: " + value);
        }
        return value;
    }

    private static String checkedCommit(String value) {
        if (!COMMIT.matcher(value).matches()) {
            throw new IllegalArgumentException("--commit-sha must be 40 or 64 lower case hexadecimal"
                    + " characters, was: " + value);
        }
        return value;
    }
}
