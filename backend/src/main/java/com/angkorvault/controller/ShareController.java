package com.angkorvault.controller;

import com.angkorvault.dto.ShareDtos.ConsumeShareResponse;
import com.angkorvault.dto.ShareDtos.CreateShareRequest;
import com.angkorvault.dto.ShareDtos.CreateShareResponse;
import com.angkorvault.dto.ShareDtos.ShareSummaryResponse;
import com.angkorvault.service.ShareService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/share")
public class ShareController {

    private final ShareService shareService;

    public ShareController(ShareService shareService) {
        this.shareService = shareService;
    }

    @PostMapping
    public ResponseEntity<CreateShareResponse> createShare(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody CreateShareRequest request,
            HttpServletRequest httpRequest
    ) {
        CreateShareResponse created = shareService.createShare(jwt.getSubject(), request, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping("/mine")
    public List<ShareSummaryResponse> listMyShares(@AuthenticationPrincipal Jwt jwt) {
        return shareService.listActiveShares(jwt.getSubject());
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<Void> revokeShare(
            @AuthenticationPrincipal Jwt jwt,
            @PathVariable String id,
            HttpServletRequest httpRequest
    ) {
        shareService.revokeShare(jwt.getSubject(), id, httpRequest);
        return ResponseEntity.noContent().build();
    }

    /**
     * Public endpoint — fetches encrypted payload and atomically decrements remaining views.
     * The decryption key resides exclusively in the browser URL fragment (#key=...) and is never sent here.
     */
    @GetMapping("/{id}")
    public ConsumeShareResponse consumeShare(@PathVariable String id, HttpServletRequest httpRequest) {
        return shareService.consumeShare(id, httpRequest);
    }
}
