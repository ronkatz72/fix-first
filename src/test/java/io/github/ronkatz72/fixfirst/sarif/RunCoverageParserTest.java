package io.github.ronkatz72.fixfirst.sarif;

import io.github.ronkatz72.fixfirst.model.RunCoverage;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** What the parser reads about the run itself. Every input here is invented. */
class RunCoverageParserTest {

    private final SarifParser parser = new SarifParser();

    private List<RunCoverage> coverageOf(String runs) throws Exception {
        String sarif = "{\"version\":\"2.1.0\",\"runs\":[" + runs + "]}";
        return parser.parseStream(new ByteArrayInputStream(sarif.getBytes(StandardCharsets.UTF_8)), "inline").runs();
    }

    private static String run(String body) {
        return "{\"tool\":{\"driver\":{\"name\":\"Scanner\",\"rules\":[]}}," + body + "}";
    }

    @Test
    void aRunThatSaysNothingButItsEmptyResultsReportsNothingElse() throws Exception {
        RunCoverage run = coverageOf(run("\"results\":[]")).get(0);

        assertEquals("Scanner", run.tool());
        assertEquals(0, run.results());
        assertNull(run.succeeded());
        assertNull(run.errors());
        assertNull(run.warnings());
        assertNull(run.notes());
        assertNull(run.artifacts());
        assertEquals(RunCoverage.Status.UNKNOWN, run.status());
    }

    @Test
    void aRunWithoutAResultsArrayDidNotReportResultsWhichIsNotZeroResults() throws Exception {
        assertNull(coverageOf(run("\"columnKind\":\"utf16CodeUnits\"")).get(0).results());
        assertNull(coverageOf(run("\"results\":null")).get(0).results());
    }

    @Test
    void anInvocationThatSucceededMakesTheRunSuccessful() throws Exception {
        RunCoverage run = coverageOf(run("\"results\":[],\"invocations\":[{\"executionSuccessful\":true}]")).get(0);

        assertEquals(Boolean.TRUE, run.succeeded());
        assertEquals(RunCoverage.Status.COMPLETED, run.status());
    }

    @Test
    void anInvocationThatFailedMakesTheRunFailedEvenWhenAnotherSucceeded() throws Exception {
        RunCoverage run = coverageOf(run("\"results\":[],\"invocations\":["
                + "{\"executionSuccessful\":true},{\"executionSuccessful\":false}]")).get(0);

        assertEquals(Boolean.FALSE, run.succeeded());
        assertTrue(run.reportsProblem());
    }

    @Test
    void successIsNotReportedWhenAnInvocationDoesNotSayItAndNoneFailed() throws Exception {
        assertNull(coverageOf(run("\"invocations\":[{\"executionSuccessful\":true},{}]")).get(0).succeeded());
        assertNull(coverageOf(run("\"invocations\":[]")).get(0).succeeded());
        assertNull(coverageOf(run("\"invocations\":[{\"executionSuccessful\":\"yes\"}]")).get(0).succeeded());
    }

    @Test
    void errorsAndWarningsAreCountedFromBothKindsOfNotificationAndALevelIsAWarningWhenMissing() throws Exception {
        RunCoverage run = coverageOf(run("\"results\":[],\"invocations\":[{\"executionSuccessful\":true,"
                + "\"toolExecutionNotifications\":[{\"level\":\"error\"},{\"level\":\"warning\"},{},{\"level\":\"note\"}],"
                + "\"toolConfigurationNotifications\":[{\"level\":\"error\"}]}]")).get(0);

        assertEquals(2, run.errors());
        assertEquals(2, run.warnings());
        assertEquals(1, run.notes());
        assertTrue(run.reportsProblem());
        assertEquals(RunCoverage.Status.FAILED, run.status());
    }

    @Test
    void anEmptyNotificationListIsReportedAsZeroAndAbsentOnesAreNotReported() throws Exception {
        RunCoverage empty = coverageOf(run("\"invocations\":[{\"executionSuccessful\":true,"
                + "\"toolExecutionNotifications\":[]}]")).get(0);
        RunCoverage absent = coverageOf(run("\"invocations\":[{\"executionSuccessful\":true}]")).get(0);

        assertEquals(0, empty.errors());
        assertEquals(0, empty.warnings());
        assertEquals(0, empty.notes());
        assertNull(absent.errors());
        assertNull(absent.warnings());
        assertNull(absent.notes());
    }

    @Test
    void theNumberOfArtifactsIsCountedWhenTheRunListsThem() throws Exception {
        assertEquals(2, coverageOf(run("\"artifacts\":[{\"location\":{\"uri\":\"a.txt\"}},{\"location\":{\"uri\":\"b.txt\"}}]"))
                .get(0).artifacts());
        assertEquals(0, coverageOf(run("\"artifacts\":[]")).get(0).artifacts());
        assertNull(coverageOf(run("\"results\":[]")).get(0).artifacts());
    }

    @Test
    void everyRunOfAFileHasItsOwnEntryInTheOrderOfTheFile() throws Exception {
        List<RunCoverage> runs = coverageOf(
                "{\"tool\":{\"driver\":{\"name\":\"First\"}},\"results\":[]},"
                        + "{\"tool\":{\"driver\":{\"name\":\"Second\"}},\"invocations\":[{\"executionSuccessful\":false}]}");

        assertEquals(List.of("First", "Second"), runs.stream().map(RunCoverage::tool).toList());
        assertNull(runs.get(0).succeeded());
        assertEquals(Boolean.FALSE, runs.get(1).succeeded());
    }
}
