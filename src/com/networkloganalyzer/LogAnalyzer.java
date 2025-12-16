package com.networkloganalyzer;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class LogAnalyzer {

    private final AnalyzerConfig config;
    private List<LogEntry> entries;

    public LogAnalyzer(AnalyzerConfig config) {
        this.config = config;
    }

    public void loadEntries(List<LogEntry> entries) {
        this.entries = entries;
    }

    public boolean hasEntries() {
        return entries != null && !entries.isEmpty();
    }

    public Map<String, Long> hitsPerIp() {
        ensureEntries();
        return entries.stream()
                .collect(Collectors.groupingBy(LogEntry::getIp, Collectors.counting()));
    }

    public Map<String, Long> hitsPerEndpoint() {
        ensureEntries();
        return entries.stream()
                .collect(Collectors.groupingBy(LogEntry::getEndpoint, Collectors.counting()));
    }

    public Map<String, Long> hitsPerMinute() {
        ensureEntries();
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
        return entries.stream()
                .collect(Collectors.groupingBy(e -> formatMinute(e.getTimestamp(), formatter), Collectors.counting()));
    }

    public Map<String, Long> errorsPerMinute() {
        ensureEntries();
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
        return entries.stream()
                .filter(e -> e.getStatusCode() >= 400)
                .collect(Collectors.groupingBy(e -> formatMinute(e.getTimestamp(), formatter), Collectors.counting()));
    }

    public double errorRate() {
        ensureEntries();
        long total = entries.size();
        long errorCount = entries.stream().filter(e -> e.getStatusCode() >= 400).count();
        if (total == 0) {
            return 0.0;
        }
        return (double) errorCount / (double) total;
    }

    public AnomalyReport runAnomalyRules() {
        ensureEntries();
        AnomalyReport report = new AnomalyReport();

        AnomalyRule spikeRule = new TrafficSpikeRule();
        AnomalyRule errorRule = new ErrorRateRule();

        // Chain of Responsibility: spikeRule -> errorRule
        spikeRule.setNext(errorRule);

        spikeRule.apply(entries, config, report);
        return report;
    }

    public static Map<String, Long> sortByValueDesc(Map<String, Long> map) {
        return map.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder()))
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        Map.Entry::getValue,
                        (a, b) -> a,
                        LinkedHashMap::new
                ));
    }

    private void ensureEntries() {
        if (!hasEntries()) {
            throw new IllegalStateException("No log entries loaded. Please parse logs first.");
        }
    }

    private String formatMinute(LocalDateTime time, DateTimeFormatter formatter) {
        LocalDateTime truncated = time.withSecond(0).withNano(0);
        return truncated.format(formatter);
    }
}
