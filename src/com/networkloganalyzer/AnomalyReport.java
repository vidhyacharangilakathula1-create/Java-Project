package com.networkloganalyzer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class AnomalyReport {
    private final List<String> messages = new ArrayList<>();

    public void addMessage(String message) {
        messages.add(message);
    }

    public boolean hasMessages() {
        return !messages.isEmpty();
    }

    public List<String> getMessages() {
        return Collections.unmodifiableList(messages);
    }
}
