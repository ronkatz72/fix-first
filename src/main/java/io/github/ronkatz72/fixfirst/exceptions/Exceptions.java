package io.github.ronkatz72.fixfirst.exceptions;

import io.github.ronkatz72.fixfirst.dedupe.PackageRef;
import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.ManifestPath;
import io.github.ronkatz72.fixfirst.prioritize.RankedFinding;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * What the exceptions of a file do to the findings of one run (#96). The findings are not changed:
 * this says which of them are accepted, and the report and the failure options go by it.
 *
 * <p>The day is given, never read from a clock, so the same input gives the same result. An
 * exception applies through the day it expires and no longer on the day after.
 */
public final class Exceptions {

    /** No exceptions: nothing is accepted. */
    public static final Exceptions NONE = new Exceptions(false, List.of(), List.of(), List.of(),
            new IdentityHashMap<>());

    /**
     * An exception that matched a finding.
     *
     * @param entry   the entry
     * @param expired true when the entry had expired on the day of the run, so that it does not
     *                accept the finding and only says that it once did
     */
    public record Applied(ExceptionEntry entry, boolean expired) {
        public boolean accepts() {
            return !expired;
        }
    }

    private final boolean used;
    private final List<ExceptionEntry> entries;
    private final List<Integer> covered;
    private final List<Boolean> partial;
    private final Map<Finding, Applied> applied;

    private Exceptions(boolean used, List<ExceptionEntry> entries, List<Integer> covered,
                       List<Boolean> partial, Map<Finding, Applied> applied) {
        this.used = used;
        this.entries = List.copyOf(entries);
        this.covered = List.copyOf(covered);
        this.partial = List.copyOf(partial);
        this.applied = applied;
    }

    /**
     * @param ranked       the ranked findings of the run
     * @param fingerprints the {@code fixFirst/v2} value of each finding and of the reports merged
     *                     into it, by identity, as
     *                     {@link io.github.ronkatz72.fixfirst.dedupe.Fingerprint#v2WithMerged} gives it
     * @param today        the day of the run, from --run-date
     */
    public static Exceptions apply(ExceptionsFile file, List<RankedFinding> ranked,
                                   Map<Finding, String> fingerprints, LocalDate today) {
        List<ExceptionEntry> entries = file.entries();
        List<Integer> covered = new ArrayList<>();
        List<Boolean> partial = new ArrayList<>();
        Map<Finding, Applied> applied = new IdentityHashMap<>();
        for (ExceptionEntry entry : entries) {
            int count = 0;
            boolean narrow = false;
            for (RankedFinding r : ranked) {
                Finding f = r.finding();
                // The finding shown is one of several tools' reports of the same issue. An entry
                // written for another tool's rule is not stale, and adding a scanner must not
                // end an acceptance, so the merged reports count too.
                List<Finding> reports = reports(r);
                boolean hit = false;
                boolean near = false;
                for (Finding report : reports) {
                    if (selects(entry, report, fingerprints.get(report))) {
                        near = true;
                        hit |= accepts(entry, report, reports, fingerprints, entries, today);
                    }
                }
                if (!hit) {
                    narrow |= near;
                    continue;
                }
                count++;
                Applied candidate = new Applied(entry, !entry.validOn(today));
                Applied current = applied.get(f);
                if (current == null || better(candidate, current)) {
                    applied.put(f, candidate);
                }
            }
            covered.add(count);
            partial.add(count == 0 && narrow);
        }
        return new Exceptions(true, entries, covered, partial, applied);
    }

    /** A valid exception beats an expired one; of two of the same kind the later expiry, then the first in the file. */
    private static boolean better(Applied candidate, Applied current) {
        if (candidate.accepts() != current.accepts()) {
            return candidate.accepts();
        }
        return candidate.entry().expires().isAfter(current.entry().expires());
    }

    /** The finding shown, first, and the reports of other tools that were merged into it. */
    private static List<Finding> reports(RankedFinding r) {
        List<Finding> reports = new ArrayList<>();
        reports.add(r.finding());
        reports.addAll(r.duplicates());
        return reports;
    }

    /**
     * True when an entry that selects one report of a finding accepts the whole finding.
     *
     * <p>A report that is less severe than the one shown cannot accept it: the entry was written
     * for something smaller than what the finding now is. And every CVE of the finding, in any of
     * its reports, needs an entry that approves it and applies in the same way (valid together, or
     * expired together). Approving one CVE does not approve the others, also when a tool that
     * names only that one reports the same issue.
     */
    private static boolean accepts(ExceptionEntry entry, Finding report, List<Finding> reports,
                                   Map<Finding, String> fingerprints, List<ExceptionEntry> all, LocalDate today) {
        if (moreSevere(reports.get(0), report)) {
            return false;
        }
        Set<String> open = new TreeSet<>();
        for (Finding each : reports) {
            // A code finding can mention a CVE in its message without being about it.
            if (PackageRef.of(each).isPresent()) {
                open.addAll(each.cves());
            }
        }
        open.removeAll(approved(entry, report, reports));
        boolean needValid = entry.validOn(today);
        return open.stream().allMatch(cve -> all.stream()
                .filter(other -> !needValid || other.validOn(today))
                .anyMatch(other -> approves(other, cve, reports, fingerprints)));
    }

    /** True when the entry approves the CVE through a report that is as severe as any that names it. */
    private static boolean approves(ExceptionEntry entry, String cve, List<Finding> reports,
                                    Map<Finding, String> fingerprints) {
        return reports.stream().anyMatch(report -> selects(entry, report, fingerprints.get(report))
                && approved(entry, report, reports).contains(cve)
                && reports.stream().noneMatch(o -> o.cves().contains(cve) && moreSevere(o, report)));
    }

    /**
     * The CVEs that an entry approves when it selects a report: the one it names, or all of the
     * report's when it names the report itself, by fingerprint or by rule and path. A report
     * without a CVE, as Grype's with only a GitHub advisory id, stands for the one CVE that
     * another tool gives for the same id.
     */
    private static Set<String> approved(ExceptionEntry entry, Finding report, List<Finding> reports) {
        if (entry.cve() != null) {
            return Set.of(entry.cve());
        }
        if (!report.cves().isEmpty()) {
            return report.cves();
        }
        Set<String> same = new TreeSet<>();
        for (Finding other : reports) {
            if (other.cves().size() == 1 && !Collections.disjoint(other.aliases(), report.aliases())) {
                same.addAll(other.cves());
            }
        }
        return same;
    }

    private static boolean moreSevere(Finding a, Finding b) {
        return a.severity().ordinal() < b.severity().ordinal();
    }

    /** True when what the entry names is in the report, before the question of what else it holds. */
    static boolean selects(ExceptionEntry entry, Finding f, String fingerprint) {
        if (entry.fingerprint() != null && !entry.fingerprint().equals(fingerprint)) {
            return false;
        }
        if (entry.cve() != null && !f.cves().contains(entry.cve())) {
            return false;
        }
        if (entry.pkg() != null) {
            // Even for any package ("*"), the report must be a dependency finding: a code
            // finding can mention a CVE in its message, and is not accepted for that.
            PackageRef pkg = PackageRef.of(f).orElse(null);
            if (pkg == null) {
                return false;
            }
            if (!ExceptionEntry.ANY_PACKAGE.equals(entry.pkg())) {
                if (!sameName(entry.pkg(), pkg.name())) {
                    return false;
                }
                if (entry.version() != null && !entry.version().equals(pkg.version())) {
                    return false;
                }
            }
        }
        if (entry.rule() != null && !entry.rule().equals(f.ruleId())) {
            return false;
        }
        return entry.path() == null || entry.path().equals(ManifestPath.normalize(f.location().uri()));
    }

    /**
     * The same package: the same name, or an entry written with its Maven group for a finding
     * whose scanner reports Java packages without it, as Grype does. An entry written without a
     * group only matches a finding that has none, so that it cannot accept a library of the same
     * name from another group ({@code com.fasterxml.jackson.core:jackson-databind} and
     * {@code tools.jackson.core:jackson-databind} are different libraries).
     */
    private static boolean sameName(String wanted, String found) {
        if (wanted.equals(found)) {
            return true;
        }
        return wanted.contains(":") && !found.contains(":")
                && wanted.substring(wanted.lastIndexOf(':') + 1).equals(found);
    }

    /**
     * True when an exceptions file was given, even an empty one. A report only has its exceptions
     * part then, so a report of a run without the option stays as it was.
     */
    public boolean used() {
        return used;
    }

    /** How many entries that match nothing a report lists; the JSON report has all of them. */
    public static final int MAX_STALE_LISTED = 10;

    /** What to do about an entry that names a finding but accepts none, for the messages. */
    public static final String PARTIAL_ADVICE = "It accepts nothing: the finding has another CVE without"
            + " an exception, or the same issue is reported with a higher severity by another tool."
            + " Decide again for the whole finding.";

    /** What to do about an entry that matches no finding, for the messages and the reports. */
    public static final String STALE_ADVICE = "Remove it from the exceptions file if the finding is fixed,"
            + " or check it for a typo.";

    /** The exception that applies to the finding, expired or not, or null when none matches. */
    public Applied of(Finding finding) {
        return applied.get(finding);
    }

    /** True when a valid exception accepts the finding. An expired one does not. */
    public boolean accepts(RankedFinding r) {
        Applied a = applied.get(r.finding());
        return a != null && a.accepts();
    }

    /** How many ranked findings each entry matched, in the order of the file. */
    public List<Integer> covered() {
        return covered;
    }

    public List<ExceptionEntry> entries() {
        return entries;
    }

    /** True when the entry at this place in the file names no finding. */
    public boolean isStale(int index) {
        return covered.get(index) == 0 && !partial.get(index);
    }

    /** True when the entry at this place in the file names a finding and accepts none; see {@link #partial()}. */
    public boolean isPartial(int index) {
        return partial.get(index);
    }

    /** The entries that matched no finding, in the order of the file. */
    public List<ExceptionEntry> stale() {
        List<ExceptionEntry> stale = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            if (isStale(i)) {
                stale.add(entries.get(i));
            }
        }
        return stale;
    }

    /**
     * The entries that name a finding but accept none: the finding has another CVE without an
     * exception, or the same issue is reported with a higher severity by another tool. They are
     * not stale, and they accept nothing, so the finding counts until someone decides again.
     */
    public List<ExceptionEntry> partial() {
        List<ExceptionEntry> result = new ArrayList<>();
        for (int i = 0; i < entries.size(); i++) {
            if (isPartial(i)) {
                result.add(entries.get(i));
            }
        }
        return result;
    }

    /**
     * The entries that still apply on {@code today} and end within {@code days} days of it, with the
     * earliest end first and, for the same day, in the order of the file. An entry ends soon even when
     * it matches nothing: the date is what matters.
     */
    public List<ExceptionEntry> endingSoon(LocalDate today, int days) {
        LocalDate last = today.plusDays(days);
        return entries.stream()
                .filter(e -> e.validOn(today) && !e.expires().isAfter(last))
                .sorted(Comparator.comparing(ExceptionEntry::expires))
                .toList();
    }

    /** How many ranked findings are accepted. */
    public long acceptedCount(List<RankedFinding> ranked) {
        return ranked.stream().filter(this::accepts).count();
    }

    /** How many ranked findings have an exception that expired. */
    public long expiredCount(List<RankedFinding> ranked) {
        return ranked.stream().filter(r -> {
            Applied a = applied.get(r.finding());
            return a != null && a.expired();
        }).count();
    }
}
