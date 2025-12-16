package com.networkloganalyzer;

import java.util.Collections;
import java.util.List;

public class ErrorRateRule implements AnomalyRule {

    private AnomalyRule next;

    @Override
    public void setNext(AnomalyRule next) {
        this.next = next;
    }

    @Override
    public void apply(List<LogEntry> entries, AnalyzerConfig config, AnomalyReport report) {
        if (entries == null || entries.isEmpty()) {
            if (next != null) {
                next.apply(entries, config, report);
            }
            return;
        }

        long total = entries.size();
        long errorCount = entries.stream()
                .filter(e -> e.getStatusCode() >= 400)
                .count();

        double errorRate = (double) errorCount / (double) total; // ratio (error % / 100)
        double threshold = config.getErrorRateThreshold();

        if (errorRate >= threshold) {
            double percentage = errorRate * 100.0;
            report.addMessage(String.format("High error rate detected: %.2f%% of %d requests", percentage, total));
        }

        if (next != null) {
            next.apply(Collections.unmodifiableList(entries), config, report);
        }
    }
}
