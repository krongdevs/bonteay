package com.bonteay.exception;

public class ScannerUnavailableException extends RuntimeException {
    private final String code;

    public ScannerUnavailableException(String code, String message) {
        super(message);
        this.code = code;
    }

    public ScannerUnavailableException(String message) {
        this("SCANNER_UNAVAILABLE", message);
    }

    public String getCode() {
        return code;
    }
}
