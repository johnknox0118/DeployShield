package com.deployshield.scanner;

import com.deployshield.common.ApiException;
import org.springframework.http.HttpStatus;

public class ScannerUnavailableException extends ApiException {
    public ScannerUnavailableException(String code, String message) {
        super(HttpStatus.SERVICE_UNAVAILABLE, code, message);
    }
}
