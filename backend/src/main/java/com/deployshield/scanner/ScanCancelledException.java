package com.deployshield.scanner;

public class ScanCancelledException extends RuntimeException {
    public ScanCancelledException(String message) {
        super(message);
    }
}
