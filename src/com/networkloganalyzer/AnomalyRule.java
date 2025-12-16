package com.networkloganalyzer;

import java.util.List;

public interface AnomalyRule {
    void setNext(AnomalyRule next);

    void apply(List<LogEntry> entries, AnalyzerConfig config, AnomalyReport report);
}
