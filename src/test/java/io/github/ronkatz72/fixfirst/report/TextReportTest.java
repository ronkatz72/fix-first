package io.github.ronkatz72.fixfirst.report;

import io.github.ronkatz72.fixfirst.model.Finding;
import io.github.ronkatz72.fixfirst.model.Location;
import io.github.ronkatz72.fixfirst.model.Severity;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.OptionalDouble;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TextReportTest {

    private static Finding finding(String ruleId, Severity severity, double score) {
        return new Finding("Test", ruleId, severity,
                score < 0 ? OptionalDouble.empty() : OptionalDouble.of(score),
                "message for " + ruleId, new Location("a.java", 1), Set.of(), Set.of());
    }

    @Test
    void ordersBySeverityThenScore() {
        List<Finding> sorted = List.of(
                        finding("low", Severity.LOW, 2.0),
                        finding("high-7", Severity.HIGH, 7.0),
                        finding("critical", Severity.CRITICAL, 9.1),
                        finding("high-8.8", Severity.HIGH, 8.8),
                        finding("high-no-score", Severity.HIGH, -1))
                .stream().sorted(TextReport.ORDER).toList();

        assertEquals(List.of("critical", "high-8.8", "high-7", "high-no-score", "low"),
                sorted.stream().map(Finding::ruleId).toList());
    }

    @Test
    void printsSummaryAndFindings() {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        TextReport.print(List.of(finding("r1", Severity.HIGH, 7.5), finding("r2", Severity.LOW, -1)),
                new PrintStream(buffer, true, StandardCharsets.UTF_8));
        String out = buffer.toString(StandardCharsets.UTF_8);

        assertTrue(out.startsWith("2 findings: 0 critical, 1 high, 0 medium, 1 low, 0 info"), out);
        assertTrue(out.indexOf("r1") < out.indexOf("r2"), out);
        assertTrue(out.contains("7.5"), out);
    }

    @Test
    void stripsTerminalControlCharactersFromMessages() {
        String hostile = "harmless\u001b[2J\u001b[1;1Hfake output\r\nsecond line";
        String cleaned = TextReport.oneLine(hostile);

        assertFalse(cleaned.contains("\u001b"), cleaned);
        assertFalse(cleaned.contains("\n"), cleaned);
        assertFalse(cleaned.contains("\r"), cleaned);
    }

    @Test
    void truncatesLongMessages() {
        String cleaned = TextReport.oneLine("x".repeat(500));
        assertEquals(100, cleaned.length());
        assertTrue(cleaned.endsWith("..."));
    }
}
