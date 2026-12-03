package com.deployshield.scanner;

public class ScannerExecutionException extends RuntimeException {

    private final String errorCode;

    public ScannerExecutionException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public ScannerExecutionException(String errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }
}
