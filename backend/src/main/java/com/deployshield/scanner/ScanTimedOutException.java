package com.deployshield.scanner;

public class ScanTimedOutException extends RuntimeException {
    public ScanTimedOutException(String message) {
        super(message);
    }
}
