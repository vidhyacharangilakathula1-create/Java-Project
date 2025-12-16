package com.networkloganalyzer;

import java.time.LocalDateTime;

public class LogEntry {
    private final String ip;
    private final String endpoint;
    private final int statusCode;
    private final long bytes;
    private final LocalDateTime timestamp;

    public LogEntry(String ip, String endpoint, int statusCode, long bytes, LocalDateTime timestamp) {
        this.ip = ip;
        this.endpoint = endpoint;
        this.statusCode = statusCode;
        this.bytes = bytes;
        this.timestamp = timestamp;
    }

    public String getIp() {
        return ip;
    }

    public String getEndpoint() {
        return endpoint;
    }

    public int getStatusCode() {
        return statusCode;
    }

    public long getBytes() {
        return bytes;
    }

    public LocalDateTime getTimestamp() {
        return timestamp;
    }
}
