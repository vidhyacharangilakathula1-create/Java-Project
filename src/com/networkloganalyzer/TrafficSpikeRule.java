package com.networkloganalyzer;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedList;
import java.util.List;
import java.util.Queue;

public class TrafficSpikeRule implements AnomalyRule {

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

        List<LogEntry> sorted = entries.stream()
                .sorted(Comparator.comparing(LogEntry::getTimestamp))
                .toList();

        Queue<LogEntry> window = new LinkedList<>();
        int threshold = config.getSpikeThresholdPerMinute();
        int maxHitsInWindow = 0;
        LocalDateTime maxWindowStart = null;

        for (LogEntry entry : sorted) {
            LocalDateTime currentTime = entry.getTimestamp();
            window.add(entry);

            while (!window.isEmpty() &&
                    Duration.between(window.peek().getTimestamp(), currentTime).toMinutes() >= 1) {
                window.poll();
            }

            if (window.size() > maxHitsInWindow) {
                maxHitsInWindow = window.size();
                maxWindowStart = window.peek().getTimestamp();
            }
        }

        if (maxHitsInWindow >= threshold && maxWindowStart != null) {
            report.addMessage("Traffic spike detected: " + maxHitsInWindow
                    + " requests within 1 minute starting at " + maxWindowStart);
        }

        if (next != null) {
            next.apply(Collections.unmodifiableList(sorted), config, report);
        }
    }
}
