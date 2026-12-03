package com.deployshield.common;

import org.springframework.http.HttpStatus;

public class ServiceBusyException extends ApiException {
    public ServiceBusyException(String code, String message) {
        super(HttpStatus.TOO_MANY_REQUESTS, code, message);
    }
}
