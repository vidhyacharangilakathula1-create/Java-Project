package com.networkloganalyzer;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class AccessLogParser extends LogParser {

    // Example Apache combined log format:
    // 127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326
    private static final Pattern LOG_PATTERN = Pattern.compile(
            "^(\\S+)\\s+-\\s+-\\s+\\[([^]]+)]\\s+\"(\\S+)\\s+([^\"]+)\"\\s+(\\d{3})\\s+(\\S+).*$");

    private static final DateTimeFormatter DATE_TIME_FORMATTER =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);

    @Override
    public List<LogEntry> parse(String logFilePath)
            throws IOException, MalformedLogException, FileEmptyException {

        List<LogEntry> entries = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new FileReader(logFilePath))) {
            String line;
            int lineNumber = 0;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                line = line.trim();
                if (line.isEmpty()) {
                    continue;
                }

                Matcher matcher = LOG_PATTERN.matcher(line);
                if (!matcher.matches()) {
                    throw new MalformedLogException("Malformed log line at " + lineNumber + ": " + line);
                }

                String ip = matcher.group(1);
                String timestampRaw = matcher.group(2);
                String method = matcher.group(3); // not used for now
                String resource = matcher.group(4);
                int status = Integer.parseInt(matcher.group(5));
                String bytesStr = matcher.group(6);
                long bytes = bytesStr.equals("-") ? 0L : Long.parseLong(bytesStr);

                ZonedDateTime zonedDateTime = ZonedDateTime.parse(timestampRaw, DATE_TIME_FORMATTER);
                LocalDateTime localDateTime = zonedDateTime.withZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime();

                LogEntry entry = new LogEntry(ip, resource, status, bytes, localDateTime);
                entries.add(entry);
            }
        }

        if (entries.isEmpty()) {
            throw new FileEmptyException("Log file is empty or contains only blank lines: " + logFilePath);
        }

        return entries;
    }
}
