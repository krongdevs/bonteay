package com.angkorvault.controller;

import com.angkorvault.dto.ProfileDtos.InitProfileRequest;
import com.angkorvault.dto.ProfileDtos.ProfileResponse;
import com.angkorvault.service.ProfileService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/profile")
public class ProfileController {

    private final ProfileService profileService;

    public ProfileController(ProfileService profileService) {
        this.profileService = profileService;
    }

    @GetMapping
    public ProfileResponse getProfile(@AuthenticationPrincipal Jwt jwt) {
        return profileService.getProfile(jwt);
    }

    @PostMapping("/init")
    public ResponseEntity<ProfileResponse> initProfile(
            @AuthenticationPrincipal Jwt jwt,
            @Valid @RequestBody InitProfileRequest request,
            HttpServletRequest httpRequest
    ) {
        ProfileResponse created = profileService.initProfile(jwt, request, httpRequest);
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }
}
