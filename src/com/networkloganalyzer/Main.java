package com.networkloganalyzer;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

public class Main {

    private static final String DEFAULT_LOG_FILE = "access.log";
    private static final String DEFAULT_CONFIG_FILE = "config.cfg";
    private static final String DEFAULT_IP_STATS_FILE = "ip_stats.csv";
    private static final String DEFAULT_ERRORS_FILE = "errors.txt";

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);

        String logFile = DEFAULT_LOG_FILE;
        String configFile = DEFAULT_CONFIG_FILE;

        System.out.println("=== Network Log Analyzer ===");
        System.out.println("Using log file: " + logFile);
        System.out.println("Using config file: " + configFile);

        AnalyzerConfig config;
        try {
            ensureFileExists(configFile, "spike.threshold=200\nerror.rate.threshold=0.05\n");
            config = new AnalyzerConfig(configFile);
        } catch (IOException e) {
            System.err.println("Failed to load config: " + e.getMessage());
            return;
        }

        LogAnalyzer analyzer = new LogAnalyzer(config);
        LogParser parser = new AccessLogParser();

        boolean running = true;
        while (running) {
            printMenu();
            System.out.print("Select option: ");
            String choice = scanner.nextLine().trim();

            try {
                switch (choice) {
                    case "1" -> parseLogs(logFile, parser, analyzer);
                    case "2" -> reportIpStats(analyzer);
                    case "3" -> reportErrorTrends(analyzer);
                    case "4" -> exportReports(analyzer);
                    case "0" -> running = false;
                    default -> System.out.println("Unknown option. Please try again.");
                }
            } catch (Exception ex) {
                System.err.println("Operation failed: " + ex.getMessage());
            }
        }

        System.out.println("Exiting Network Log Analyzer.");
    }

    private static void printMenu() {
        System.out.println();
        System.out.println("Menu:");
        System.out.println("1) Parse logs");
        System.out.println("2) Report IP statistics");
        System.out.println("3) Error trends");
        System.out.println("4) Export reports");
        System.out.println("0) Exit");
    }

    private static void parseLogs(String logFile, LogParser parser, LogAnalyzer analyzer) {
        try {
            ensureFileExists(logFile, sampleLogContent());
            List<LogEntry> entries = parser.parse(logFile);
            analyzer.loadEntries(entries);
            System.out.println("Parsed " + entries.size() + " log entries.");

            AnomalyReport report = analyzer.runAnomalyRules();
            if (report.hasMessages()) {
                System.out.println("Anomalies detected (rules pipeline):");
                report.getMessages().forEach(msg -> System.out.println(" - " + msg));
            } else {
                System.out.println("No anomalies detected by rules.");
            }
        } catch (IOException | MalformedLogException | FileEmptyException e) {
            System.err.println("Failed to parse logs: " + e.getMessage());
        }
    }

    private static void reportIpStats(LogAnalyzer analyzer) {
        if (!analyzer.hasEntries()) {
            System.out.println("No log data loaded. Choose 'Parse logs' first.");
            return;
        }

        Map<String, Long> hitsPerIp = LogAnalyzer.sortByValueDesc(analyzer.hitsPerIp());

        System.out.println("IP hit frequency distribution:");
        hitsPerIp.forEach((ip, count) -> System.out.println(ip + ": " + count + " hits"));

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(DEFAULT_IP_STATS_FILE))) {
            writer.write("ip,count\n");
            for (Map.Entry<String, Long> entry : hitsPerIp.entrySet()) {
                writer.write(entry.getKey() + "," + entry.getValue());
                writer.newLine();
            }
        } catch (IOException e) {
            System.err.println("Failed to write IP stats CSV: " + e.getMessage());
        }
    }

    private static void reportErrorTrends(LogAnalyzer analyzer) {
        if (!analyzer.hasEntries()) {
            System.out.println("No log data loaded. Choose 'Parse logs' first.");
            return;
        }

        Map<String, Long> errorsPerMinute = LogAnalyzer.sortByValueDesc(analyzer.errorsPerMinute());
        double errorRate = analyzer.errorRate();

        System.out.println("Error trends (requests/minute with errors):");
        errorsPerMinute.forEach((minute, count) -> System.out.println(minute + ": " + count + " error(s)"));
        System.out.printf("Overall error rate: %.2f%%%n", errorRate * 100.0);

        try (BufferedWriter writer = new BufferedWriter(new FileWriter(DEFAULT_ERRORS_FILE))) {
            writer.write("Error trends by minute\n");
            for (Map.Entry<String, Long> entry : errorsPerMinute.entrySet()) {
                writer.write(entry.getKey() + " -> " + entry.getValue() + " error(s)");
                writer.newLine();
            }
            writer.write(String.format("Overall error rate: %.2f%%%n", errorRate * 100.0));
        } catch (IOException e) {
            System.err.println("Failed to write error trends: " + e.getMessage());
        }
    }

    private static void exportReports(LogAnalyzer analyzer) {
        if (!analyzer.hasEntries()) {
            System.out.println("No log data loaded. Choose 'Parse logs' first.");
            return;
        }

        reportIpStats(analyzer);
        reportErrorTrends(analyzer);
        System.out.println("Exported reports to '" + DEFAULT_IP_STATS_FILE + "' and '" + DEFAULT_ERRORS_FILE + "'.");
    }

    private static void ensureFileExists(String pathStr, String defaultContent) throws IOException {
        Path path = Paths.get(pathStr);
        if (!Files.exists(path)) {
            Files.writeString(path, defaultContent);
        }
    }

    private static String sampleLogContent() {
        return "127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] \"GET /index.html HTTP/1.1\" 200 1024\n" +
               "127.0.0.1 - - [10/Oct/2000:13:56:01 -0700] \"GET /index.html HTTP/1.1\" 200 2048\n" +
               "10.0.0.5 - - [10/Oct/2000:13:56:15 -0700] \"GET /api/data HTTP/1.1\" 500 512\n" +
               "10.0.0.5 - - [10/Oct/2000:13:56:45 -0700] \"GET /api/data HTTP/1.1\" 500 512\n";
    }
}
