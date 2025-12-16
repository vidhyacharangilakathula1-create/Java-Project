package com.networkloganalyzer;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

public class AnalyzerConfig {
    private final Properties properties = new Properties();

    public AnalyzerConfig(String configPath) throws IOException {
        try (InputStream in = new FileInputStream(configPath)) {
            properties.load(in);
        }
    }

    public int getSpikeThresholdPerMinute() {
        String value = properties.getProperty("spike.threshold", "200");
        return Integer.parseInt(value);
    }

    public double getErrorRateThreshold() {
        String value = properties.getProperty("error.rate.threshold", "0.05");
        return Double.parseDouble(value);
    }
}
