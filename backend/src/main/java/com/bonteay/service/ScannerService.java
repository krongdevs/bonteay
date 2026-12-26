package com.bonteay.service;

import com.bonteay.dto.ScannerDtos.ScanReportDto;
import com.bonteay.dto.ScannerDtos.ScannerStatusDto;
import com.bonteay.exception.BadRequestException;
import com.bonteay.exception.ScannerUnavailableException;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Service;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.time.Duration;
import java.util.List;

/**
 * Proxies uploaded files purely in memory to the loopback-only Python scanner microservice.
 * Uploaded bytes are NEVER persisted to disk or database.
 */
@Service
public class ScannerService {

    private static final Logger log = LoggerFactory.getLogger(ScannerService.class);

    private final boolean enabled;
    private final String baseUrl;
    private final String internalToken;
    private final long maxFileBytes;
    private final RestClient restClient;

    public ScannerService(
            @Value("${bonteay.scanner.enabled:true}") boolean enabled,
            @Value("${bonteay.scanner.base-url:http://127.0.0.1:8082}") String baseUrl,
            @Value("${bonteay.scanner.internal-token:}") String internalToken,
            @Value("${bonteay.scanner.timeout-seconds:15}") int timeoutSeconds,
            @Value("${bonteay.scanner.max-file-bytes:26214400}") long maxFileBytes
    ) {
        this.enabled = enabled;
        this.baseUrl = baseUrl.replaceAll("/+$", "");
        this.internalToken = internalToken == null ? "" : internalToken.trim();
        this.maxFileBytes = maxFileBytes;

        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(3));
        factory.setReadTimeout(Duration.ofSeconds(Math.max(5, timeoutSeconds)));

        this.restClient = RestClient.builder()
                .baseUrl(this.baseUrl)
                .requestFactory(factory)
                .build();
    }

    public long getMaxFileBytes() {
        return maxFileBytes;
    }

    public ScannerStatusDto getStatus() {
        if (!enabled) {
            return new ScannerStatusDto(false, false, "", List.of(), maxFileBytes);
        }
        try {
            PythonHealthResponse health = restClient.get()
                    .uri("/internal/v1/health")
                    .retrieve()
                    .body(PythonHealthResponse.class);
            if (health == null || !"ok".equalsIgnoreCase(health.status())) {
                return new ScannerStatusDto(true, false, "", List.of(), maxFileBytes);
            }
            return new ScannerStatusDto(
                    true,
                    true,
                    health.version() == null ? "" : health.version(),
                    health.engines() == null ? List.of() : health.engines(),
                    health.maxFileBytes() > 0 ? health.maxFileBytes() : maxFileBytes
            );
        } catch (RestClientException ex) {
            log.debug("Python scanner health check unreachable at {}", baseUrl);
            return new ScannerStatusDto(true, false, "", List.of(), maxFileBytes);
        }
    }

    public ScanReportDto scanFile(MultipartFile file) {
        if (!enabled) {
            throw new ScannerUnavailableException("SCANNER_DISABLED", "File scanner service is disabled.");
        }
        if (file == null || file.isEmpty()) {
            throw new BadRequestException("Please select a non-empty file to scan.");
        }
        if (file.getSize() > maxFileBytes) {
            throw new BadRequestException("File exceeds maximum scan size (" + (maxFileBytes / (1024 * 1024)) + " MB).");
        }

        final byte[] bytes;
        try {
            bytes = file.getBytes();
        } catch (IOException ex) {
            throw new BadRequestException("Unable to read uploaded file payload.");
        }
        if (bytes.length == 0) {
            throw new BadRequestException("Uploaded file is empty.");
        }
        if (bytes.length > maxFileBytes) {
            throw new BadRequestException("File exceeds maximum scan size (" + (maxFileBytes / (1024 * 1024)) + " MB).");
        }

        String rawName = file.getOriginalFilename();
        String safeFilename = (rawName == null || rawName.isBlank()) ? "unnamed" : rawName;

        ByteArrayResource resource = new ByteArrayResource(bytes) {
            @Override
            public String getFilename() {
                return safeFilename;
            }
        };

        MultiValueMap<String, Object> body = new LinkedMultiValueMap<>();
        body.add("file", resource);

        try {
            RestClient.RequestBodySpec req = restClient.post()
                    .uri("/internal/v1/scan")
                    .contentType(MediaType.MULTIPART_FORM_DATA);
            if (!internalToken.isEmpty()) {
                req = req.header("X-Scanner-Token", internalToken);
            }
            ScanReportDto report = req.body(body)
                    .retrieve()
                    .body(ScanReportDto.class);
            if (report == null) {
                throw new ScannerUnavailableException("File scanner returned an empty response.");
            }
            return report;
        } catch (RestClientException ex) {
            log.warn("Python scanner unavailable at {}: {}", baseUrl, ex.getMessage());
            throw new ScannerUnavailableException(
                    "Python file scanner service is currently unavailable. Start Bonteay via ./start.sh to enable scanning."
            );
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private record PythonHealthResponse(
            String status,
            String version,
            List<String> engines,
            long maxFileBytes
    ) {
    }
}
