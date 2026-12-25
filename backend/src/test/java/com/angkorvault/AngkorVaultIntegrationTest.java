package com.angkorvault;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class AngkorVaultIntegrationTest {

    private static Path tempDbFile;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @DynamicPropertySource
    static void overrideProps(DynamicPropertyRegistry registry) throws Exception {
        tempDbFile = Files.createTempFile("angkorvault-test-", ".db");
        Files.deleteIfExists(tempDbFile);
        registry.add("spring.datasource.url", () ->
                "jdbc:sqlite:" + tempDbFile.toAbsolutePath() + "?busy_timeout=5000&journal_mode=WAL&foreign_keys=ON");
        registry.add("angkorvault.security.dev-auth.enabled", () -> "true");
    }

    private String b64(int bytes) {
        byte[] buf = new byte[bytes];
        for (int i = 0; i < bytes; i++) {
            buf[i] = (byte) (i + 1);
        }
        return Base64.getEncoder().encodeToString(buf);
    }

    private String mintToken(String email, List<String> roles) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/dev/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", email,
                                "roles", roles
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        return json.get("accessToken").asText();
    }

    private void initProfile(String token) throws Exception {
        mockMvc.perform(post("/api/v1/profile/init")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16),
                                "kdfIterations", 600_000,
                                "kdfVerifier", b64(32),
                                "kdfVerifierIv", b64(12)
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.kdfIterations").value(600_000));
    }

    @BeforeEach
    void checkHealthEndpoint() throws Exception {
        mockMvc.perform(get("/api/v1/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void unauthenticatedRequestsAreRejected() throws Exception {
        mockMvc.perform(get("/api/v1/profile")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/vault")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/audit")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/share/mine")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/audit/admin")).andExpect(status().isUnauthorized());
    }

    @Test
    void fullZeroKnowledgeFlowEnforcesIsolationValidationAndAtomicShare() throws Exception {
        String aliceEmail = "alice-" + UUID.randomUUID() + "@example.com";
        String bobEmail = "bob-" + UUID.randomUUID() + "@example.com";
        String adminEmail = "admin-" + UUID.randomUUID() + "@example.com";

        String aliceToken = mintToken(aliceEmail, List.of("USER"));
        String bobToken = mintToken(bobEmail, List.of("USER"));
        String adminToken = mintToken(adminEmail, List.of("ADMIN"));

        // Profile not yet initialized
        mockMvc.perform(get("/api/v1/profile")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNotFound());

        // Reject low PBKDF2 iterations
        mockMvc.perform(post("/api/v1/profile/init")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16),
                                "kdfIterations", 100_000
                        ))))
                .andExpect(status().isBadRequest());

        initProfile(aliceToken);
        initProfile(bobToken);

        // Duplicate init rejected
        mockMvc.perform(post("/api/v1/profile/init")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16),
                                "kdfIterations", 600_000
                        ))))
                .andExpect(status().isConflict());

        // Reject invalid IV length (must be 12 bytes)
        mockMvc.perform(post("/api/v1/vault")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48),
                                "iv", b64(16),
                                "category", "login"
                        ))))
                .andExpect(status().isBadRequest());

        // Create vault item for Alice
        MvcResult createRes = mockMvc.perform(post("/api/v1/vault")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(64),
                                "iv", b64(12),
                                "category", "login"
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.category").value("login"))
                .andReturn();

        String itemId = objectMapper.readTree(createRes.getResponse().getContentAsString()).get("id").asText();

        // Bob cannot read, update, or delete Alice's item
        mockMvc.perform(get("/api/v1/vault")
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        mockMvc.perform(put("/api/v1/vault/" + itemId)
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(64),
                                "iv", b64(12),
                                "category", "note"
                        ))))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/vault/" + itemId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isNotFound());

        // Alice updates and deletes her item
        mockMvc.perform(put("/api/v1/vault/" + itemId)
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(80),
                                "iv", b64(12),
                                "category", "card"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.category").value("card"));

        mockMvc.perform(delete("/api/v1/vault/" + itemId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNoContent());

        // One-time share with maxViews = 2
        String expiresAt = Instant.now().plus(1, ChronoUnit.HOURS).toString();
        MvcResult shareRes = mockMvc.perform(post("/api/v1/share")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48),
                                "iv", b64(12),
                                "expiresAt", expiresAt,
                                "maxViews", 2
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.maxViews").value(2))
                .andReturn();
        String shareId = objectMapper.readTree(shareRes.getResponse().getContentAsString()).get("shareId").asText();

        // Owner sees active share in /mine
        mockMvc.perform(get("/api/v1/share/mine")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(shareId));

        // Public view 1 -> remaining 1
        mockMvc.perform(get("/api/v1/share/" + shareId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.remainingViews").value(1));

        // Public view 2 -> remaining 0 & destroyed
        mockMvc.perform(get("/api/v1/share/" + shareId))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.remainingViews").value(0));

        // Public view 3 -> gone / not found
        mockMvc.perform(get("/api/v1/share/" + shareId))
                .andExpect(status().isNotFound());

        // Create and revoke a share
        MvcResult revokeRes = mockMvc.perform(post("/api/v1/share")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48),
                                "iv", b64(12),
                                "expiresAt", expiresAt,
                                "maxViews", 1
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String revokeId = objectMapper.readTree(revokeRes.getResponse().getContentAsString()).get("shareId").asText();

        mockMvc.perform(delete("/api/v1/share/" + revokeId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNoContent());

        // Audit logs for Alice
        MvcResult auditRes = mockMvc.perform(get("/api/v1/audit")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode auditJson = objectMapper.readTree(auditRes.getResponse().getContentAsString());
        assertThat(auditJson.get("totalElements").asLong()).isGreaterThanOrEqualTo(6);

        // RBAC on /api/v1/audit/admin
        mockMvc.perform(get("/api/v1/audit/admin")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/audit/admin")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").isNumber());
    }
}
