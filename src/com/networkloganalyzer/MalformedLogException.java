package com.networkloganalyzer;

public class MalformedLogException extends Exception {
    public MalformedLogException(String message) {
        super(message);
    }

    public MalformedLogException(String message, Throwable cause) {
        super(message, cause);
    }
}
