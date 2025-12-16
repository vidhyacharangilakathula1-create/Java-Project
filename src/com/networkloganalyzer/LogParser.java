package com.networkloganalyzer;

import java.io.IOException;
import java.util.List;

public abstract class LogParser {
    public abstract List<LogEntry> parse(String logFilePath)
            throws IOException, MalformedLogException, FileEmptyException;
}
