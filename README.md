# Network Log Analyzer

## Objective
Parse and analyze server access logs to identify traffic spikes, errors, and access patterns.

- **Inputs**: `access.log`, `config.cfg`
- **Outputs**: `ip_stats.csv`, `errors.txt`

## Features
- **Log parsing** via regex for Apache-style access logs
- **IP statistics**: frequency distribution of hits per IP
- **Endpoint statistics**: hits per endpoint
- **Time-based analysis**: hits and errors per minute
- **Error trends**: per-minute error counts and overall error rate
- **Anomaly detection** using a Chain of Responsibility rules pipeline

## Core Concepts
- **Math & statistics**
  - Frequency distributions (IP / endpoint / minute)
  - Rate calculations (requests per minute)
  - Ratios (error percentage = error_count / total_requests)
- **Collections**
  - `Map<String, Long>` for counts
  - `Queue<LogEntry>` for sliding windows over time

## Design Overview
- **OOP Design**
  - `LogEntry`: represents one parsed log line
  - `LogParser` (abstract): base class for log parsers
  - `AccessLogParser`: concrete parser using regex
  - `AnomalyRule` (interface): contract for anomaly detection rules
  - `TrafficSpikeRule`: detects spikes using a sliding time window
  - `ErrorRateRule`: detects high error rate by ratio
  - `LogAnalyzer`: aggregates statistics and runs rules
  - `MalformedLogException`, `FileEmptyException`: custom exceptions
- **Pattern**
  - **Chain of Responsibility**: `TrafficSpikeRule → ErrorRateRule`

## CLI Flow
Run the main program and use the menu:

1. **Parse logs**
   - Ensures `config.cfg` and `access.log` exist (creates defaults if missing)
   - Parses `access.log` into `LogEntry` objects
   - Runs anomaly rules and prints any detected anomalies

2. **Report IP statistics**
   - Shows IP → hit count frequency distribution
   - Writes `ip_stats.csv` with `ip,count` columns

3. **Error trends**
   - Shows error counts per minute
   - Shows overall error rate as a percentage
   - Writes `errors.txt` with error trends and overall error rate

4. **Export reports**
   - Runs both IP statistics and error trends exports

0. **Exit**

## Configuration
`config.cfg` uses Java `Properties` format:

```properties
spike.threshold=200
error.rate.threshold=0.05
```

- **`spike.threshold`**: maximum allowed requests in any 1-minute window
- **`error.rate.threshold`**: maximum allowed error ratio (e.g., `0.05` = 5%)

## Building and Running (Java)
From the project root:

```bash
javac -d out src/com/networkloganalyzer/*.java
java -cp out com.networkloganalyzer.Main
```

On Windows PowerShell, run the commands separately (no `&&`).
