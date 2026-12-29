package com.bonteay;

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
class BonteayIntegrationTest {

    private static Path tempDbFile;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private com.bonteay.service.TotpService totpService;

    @Autowired
    private com.bonteay.service.FileStoreService fileStoreService;

    @Autowired
    private com.bonteay.repository.StoredFileRepository storedFileRepository;

    private static Path tempFileStoreDir;

    @DynamicPropertySource
    static void overrideProps(DynamicPropertyRegistry registry) throws Exception {
        tempDbFile = Files.createTempFile("bonteay-test-", ".db");
        Files.deleteIfExists(tempDbFile);
        tempFileStoreDir = Files.createTempDirectory("bonteay-filestore-test-");
        registry.add("spring.datasource.url", () ->
                "jdbc:sqlite:" + tempDbFile.toAbsolutePath() + "?busy_timeout=5000&journal_mode=WAL&foreign_keys=ON");
        registry.add("bonteay.security.dev-auth.enabled", () -> "true");
        registry.add("bonteay.file-store.root-dir", () -> tempFileStoreDir.toAbsolutePath().toString());
        registry.add("bonteay.file-store.key-file", () -> tempFileStoreDir.resolve(".filestore.key").toAbsolutePath().toString());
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
                .andExpect(header().string("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"))
                .andExpect(header().string("Cache-Control", org.hamcrest.Matchers.containsString("no-store")))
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

        // Bob cannot revoke Alice's share link
        mockMvc.perform(delete("/api/v1/share/" + revokeId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/share/" + revokeId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNoContent());

        // Reject malformed non-UUID path IDs before hitting database
        mockMvc.perform(put("/api/v1/vault/not-a-uuid")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(64),
                                "iv", b64(12),
                                "category", "login"
                        ))))
                .andExpect(status().isBadRequest());
        mockMvc.perform(delete("/api/v1/vault/not-a-uuid")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isBadRequest());
        mockMvc.perform(get("/api/v1/share/not-a-uuid"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(delete("/api/v1/share/not-a-uuid")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isBadRequest());

        // Audit logs for Alice include CONSUME_SHARE events
        MvcResult auditRes = mockMvc.perform(get("/api/v1/audit")
                        .header("Authorization", "Bearer " + aliceToken)
                        .header("X-Forwarded-For", "203.0.113.99"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-RateLimit-Limit"))
                .andReturn();
        JsonNode auditJson = objectMapper.readTree(auditRes.getResponse().getContentAsString());
        assertThat(auditJson.get("totalElements").asLong()).isGreaterThanOrEqualTo(8);
        assertThat(auditRes.getResponse().getContentAsString()).contains("CONSUME_SHARE");
        // Untrusted proxy headers must NOT spoof recorded audit IP
        assertThat(auditRes.getResponse().getContentAsString()).doesNotContain("203.0.113.99");

        // Verify CONSUME_SHARE filter works
        mockMvc.perform(get("/api/v1/audit?action=CONSUME_SHARE")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2));

        // RBAC on /api/v1/audit/admin
        mockMvc.perform(get("/api/v1/audit/admin")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/v1/audit/admin")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").isNumber());
    }

    @Test
    void spoofedForwardedForCannotBypassClientIpExtraction() {
        org.springframework.mock.web.MockHttpServletRequest req =
                new org.springframework.mock.web.MockHttpServletRequest();
        req.setRemoteAddr("198.51.100.10");
        req.addHeader("X-Forwarded-For", "203.0.113.77");
        assertThat(com.bonteay.service.CryptoPayloadValidator.extractClientIp(req))
                .isEqualTo("198.51.100.10");
    }

    @Test
    void sensitiveWriteRateLimitEmitsRetryAfterHeader() throws Exception {
        String lastRetryAfter = null;
        int lastStatus = 0;
        for (int i = 0; i < 25; i++) {
            MvcResult res = mockMvc.perform(post("/api/v1/dev/token")
                            .with(req -> {
                                req.setRemoteAddr("198.51.100.42");
                                return req;
                            })
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "email", "rl-" + i + "@example.com",
                                    "roles", List.of("USER")
                            ))))
                    .andReturn();
            lastStatus = res.getResponse().getStatus();
            if (lastStatus == 429) {
                lastRetryAfter = res.getResponse().getHeader("Retry-After");
                break;
            }
        }
        assertThat(lastStatus).isEqualTo(429);
        assertThat(lastRetryAfter).isNotBlank();
    }

    @Test
    void foldersSubfoldersSharedMembersAndBatchImportWorkSecurely() throws Exception {
        String ip = "198.51.100.77";
        String aliceEmail = "folders-" + UUID.randomUUID() + "@example.com";
        String aliceToken = objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", aliceEmail, "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
        String bobToken = objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", "folders-bob-" + UUID.randomUUID() + "@example.com", "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
        mockMvc.perform(post("/api/v1/profile/init").with(req -> { req.setRemoteAddr(ip); return req; })
                .header("Authorization", "Bearer " + aliceToken).contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("kdfSalt", b64(16), "kdfIterations", 600_000, "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated());
        mockMvc.perform(post("/api/v1/profile/init").with(req -> { req.setRemoteAddr(ip); return req; })
                .header("Authorization", "Bearer " + bobToken).contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(Map.of("kdfSalt", b64(16), "kdfIterations", 600_000, "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated());

        // Create top-level folder
        MvcResult parentRes = mockMvc.perform(post("/api/v1/folders")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedName", b64(32),
                                "iv", b64(12),
                                "isShared", true
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.isShared").value(true))
                .andReturn();
        String parentId = objectMapper.readTree(parentRes.getResponse().getContentAsString()).get("id").asText();

        // Create subfolder under parent
        MvcResult childRes = mockMvc.perform(post("/api/v1/folders")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedName", b64(32),
                                "iv", b64(12),
                                "parentId", parentId
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.parentId").value(parentId))
                .andReturn();
        String childId = objectMapper.readTree(childRes.getResponse().getContentAsString()).get("id").asText();

        // Reject circular move (parent into its own subfolder)
        mockMvc.perform(put("/api/v1/folders/" + parentId)
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedName", b64(32),
                                "iv", b64(12),
                                "parentId", childId
                        ))))
                .andExpect(status().isBadRequest());

        // Add & remove member on shared folder (Bob cannot modify Alice's folder)
        mockMvc.perform(post("/api/v1/folders/" + parentId + "/members")
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "intruder@example.com",
                                "permission", "EDIT"
                        ))))
                .andExpect(status().isNotFound());

        MvcResult memberRes = mockMvc.perform(post("/api/v1/folders/" + parentId + "/members")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "teammate@example.com",
                                "permission", "EDIT"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members[0].email").value("teammate@example.com"))
                .andReturn();
        String memberId = objectMapper.readTree(memberRes.getResponse().getContentAsString())
                .get("members").get(0).get("id").asText();

        mockMvc.perform(delete("/api/v1/folders/" + parentId + "/members/" + memberId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.members").isEmpty());

        // Batch import 2 encrypted items into subfolder
        mockMvc.perform(post("/api/v1/vault/batch")
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "items", List.of(
                                        Map.of("encryptedData", b64(48), "iv", b64(12), "category", "login", "folderId", childId),
                                        Map.of("encryptedData", b64(48), "iv", b64(12), "category", "note", "folderId", childId)
                                )
                        ))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.importedCount").value(2));

        // Deleting parent folder safely unassigns items (does NOT delete vault items!)
        mockMvc.perform(delete("/api/v1/folders/" + parentId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/v1/vault")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(2))
                .andExpect(jsonPath("$[0].folderId").isEmpty());
    }

    @Test
    void sharedFolderE2eeKeyExchangeAtomicCreateAndRbacEnforcementWork() throws Exception {
        String ip = "198.51.100.91";
        String ownerEmail = "sf-owner-" + UUID.randomUUID() + "@example.com";
        String readerEmail = "sf-reader-" + UUID.randomUUID() + "@example.com";
        String editorEmail = "sf-editor-" + UUID.randomUUID() + "@example.com";
        String managerEmail = "sf-manager-" + UUID.randomUUID() + "@example.com";
        String lateEmail = "sf-late-" + UUID.randomUUID() + "@example.com";

        String ownerToken = mintTestToken(ip, ownerEmail);
        String readerToken = mintTestToken(ip, readerEmail);
        String editorToken = mintTestToken(ip, editorEmail);
        String managerToken = mintTestToken(ip, managerEmail);

        // Owner initializes vault without keys, then provisions keys via PUT /api/v1/profile/keys
        mockMvc.perform(post("/api/v1/profile/init").with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16), "kdfIterations", 600_000,
                                "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.publicKeySpki").isEmpty());

        String ownerPub = b64(64);
        mockMvc.perform(put("/api/v1/profile/keys").with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "publicKeySpki", ownerPub,
                                "encryptedPrivateKey", b64(96),
                                "privateKeyIv", b64(12)))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.publicKeySpki").value(ownerPub));

        // Overwriting an existing keypair must be rejected (409) to avoid orphaning wrapped folder keys
        mockMvc.perform(put("/api/v1/profile/keys").with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "publicKeySpki", b64(64),
                                "encryptedPrivateKey", b64(96),
                                "privateKeyIv", b64(12)))))
                .andExpect(status().isConflict());

        // Reader, Editor, Manager initialize vaults WITH keypairs
        String readerPub = b64(64);
        for (Map.Entry<String, String> entry : List.of(
                Map.entry(readerToken, readerPub),
                Map.entry(editorToken, b64(64)),
                Map.entry(managerToken, b64(64)))) {
            mockMvc.perform(post("/api/v1/profile/init").with(req -> { req.setRemoteAddr(ip); return req; })
                            .header("Authorization", "Bearer " + entry.getKey()).contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(Map.of(
                                    "kdfSalt", b64(16), "kdfIterations", 600_000,
                                    "kdfVerifier", b64(32), "kdfVerifierIv", b64(12),
                                    "publicKeySpki", entry.getValue(),
                                    "encryptedPrivateKey", b64(96),
                                    "privateKeyIv", b64(12)))))
                    .andExpect(status().isCreated())
                    .andExpect(jsonPath("$.publicKeySpki").value(entry.getValue()));
        }

        // Recipient lookup returns public key for initialized user, hasVault=false for unregistered email
        mockMvc.perform(get("/api/v1/folders/recipient-key")
                        .param("email", readerEmail)
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasVault").value(true))
                .andExpect(jsonPath("$.publicKeySpki").value(readerPub));

        mockMvc.perform(get("/api/v1/folders/recipient-key")
                        .param("email", lateEmail)
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hasVault").value(false))
                .andExpect(jsonPath("$.publicKeySpki").isEmpty());

        // Atomic shared folder creation rejecting self-share leaves no orphan folder
        mockMvc.perform(post("/api/v1/folders")
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedName", b64(32), "iv", b64(12),
                                "isShared", true,
                                "ownerWrappedKey", b64(128),
                                "initialMember", Map.of(
                                        "email", ownerEmail,
                                        "permission", "EDIT",
                                        "wrappedFolderKey", b64(128))))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(get("/api/v1/folders")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        // Atomic create with Reader initial member
        String readerWrappedKey = b64(128);
        MvcResult createRes = mockMvc.perform(post("/api/v1/folders")
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedName", b64(32), "iv", b64(12),
                                "isShared", true,
                                "ownerWrappedKey", b64(128),
                                "initialMember", Map.of(
                                        "email", readerEmail,
                                        "permission", "READ",
                                        "wrappedFolderKey", readerWrappedKey)))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accessRole").value("OWNER"))
                .andExpect(jsonPath("$.members[0].email").value(readerEmail))
                .andExpect(jsonPath("$.members[0].hasKey").value(true))
                .andReturn();
        String folderId = objectMapper.readTree(createRes.getResponse().getContentAsString()).get("id").asText();

        // Add Editor, Manager, and pending (not-yet-registered) member
        mockMvc.perform(post("/api/v1/folders/" + folderId + "/members")
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", editorEmail, "permission", "EDIT", "wrappedFolderKey", b64(128)))))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/folders/" + folderId + "/members")
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", managerEmail, "permission", "MANAGE", "wrappedFolderKey", b64(128)))))
                .andExpect(status().isOk());
        mockMvc.perform(post("/api/v1/folders/" + folderId + "/members")
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", lateEmail, "permission", "READ"))))
                .andExpect(status().isOk());

        // Owner creates an item in the shared folder
        MvcResult itemRes = mockMvc.perform(post("/api/v1/vault")
                        .header("Authorization", "Bearer " + ownerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48), "iv", b64(12),
                                "category", "login", "folderId", folderId))))
                .andExpect(status().isCreated())
                .andReturn();
        String ownerItemId = objectMapper.readTree(itemRes.getResponse().getContentAsString()).get("id").asText();

        // READER sees the shared folder (with their wrapped key) & item, but CANNOT mutate anything (403)
        mockMvc.perform(get("/api/v1/folders").header("Authorization", "Bearer " + readerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(folderId))
                .andExpect(jsonPath("$[0].accessRole").value("READ"))
                .andExpect(jsonPath("$[0].ownerEmail").value(ownerEmail))
                .andExpect(jsonPath("$[0].wrappedFolderKey").value(readerWrappedKey));
        mockMvc.perform(get("/api/v1/vault").header("Authorization", "Bearer " + readerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(ownerItemId))
                .andExpect(jsonPath("$[0].accessRole").value("READ"))
                .andExpect(jsonPath("$[0].ownerEmail").value(ownerEmail));
        mockMvc.perform(post("/api/v1/vault")
                        .header("Authorization", "Bearer " + readerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48), "iv", b64(12),
                                "category", "login", "folderId", folderId))))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/v1/vault/" + ownerItemId)
                        .header("Authorization", "Bearer " + readerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48), "iv", b64(12),
                                "category", "login", "folderId", folderId))))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/v1/vault/" + ownerItemId).header("Authorization", "Bearer " + readerToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/api/v1/folders/" + folderId).header("Authorization", "Bearer " + readerToken))
                .andExpect(status().isForbidden());

        // EDITOR can create & update items in the shared folder, but CANNOT extract item out or manage members
        MvcResult editorItemRes = mockMvc.perform(post("/api/v1/vault")
                        .header("Authorization", "Bearer " + editorToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48), "iv", b64(12),
                                "category", "note", "folderId", folderId))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accessRole").value("EDIT"))
                .andReturn();
        String editorItemId = objectMapper.readTree(editorItemRes.getResponse().getContentAsString()).get("id").asText();

        mockMvc.perform(put("/api/v1/vault/" + ownerItemId)
                        .header("Authorization", "Bearer " + editorToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(64), "iv", b64(12),
                                "category", "login", "folderId", folderId))))
                .andExpect(status().isOk());
        mockMvc.perform(put("/api/v1/vault/" + ownerItemId)
                        .header("Authorization", "Bearer " + editorToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(64), "iv", b64(12),
                                "category", "login", "folderId", ""))))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/v1/folders/" + folderId + "/members")
                        .header("Authorization", "Bearer " + editorToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "someone@example.com", "permission", "READ"))))
                .andExpect(status().isForbidden());

        // MANAGE can rename folder & remove members, but CANNOT delete folder
        mockMvc.perform(put("/api/v1/folders/" + folderId)
                        .header("Authorization", "Bearer " + managerToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedName", b64(36), "iv", b64(12)))))
                .andExpect(status().isOk());
        mockMvc.perform(delete("/api/v1/folders/" + folderId).header("Authorization", "Bearer " + managerToken))
                .andExpect(status().isForbidden());

        // Late user initializes vault -> pending invitation is automatically linked by sub
        String lateToken = mintTestToken(ip, lateEmail);
        mockMvc.perform(post("/api/v1/profile/init").with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + lateToken).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16), "kdfIterations", 600_000,
                                "kdfVerifier", b64(32), "kdfVerifierIv", b64(12),
                                "publicKeySpki", b64(64),
                                "encryptedPrivateKey", b64(96),
                                "privateKeyIv", b64(12)))))
                .andExpect(status().isCreated());
        mockMvc.perform(get("/api/v1/folders").header("Authorization", "Bearer " + lateToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(folderId))
                .andExpect(jsonPath("$[0].accessRole").value("READ"))
                .andExpect(jsonPath("$[0].wrappedFolderKey").isEmpty());

        // Removing editor revokes their access immediately — even to the item they created in the folder
        String editorMemberId = null;
        var membersNode = objectMapper.readTree(mockMvc.perform(get("/api/v1/folders")
                        .header("Authorization", "Bearer " + ownerToken))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString())
                .get(0).get("members");
        for (var m : membersNode) {
            if (editorEmail.equalsIgnoreCase(m.get("email").asText())) {
                editorMemberId = m.get("id").asText();
            }
        }
        mockMvc.perform(delete("/api/v1/folders/" + folderId + "/members/" + editorMemberId)
                        .header("Authorization", "Bearer " + managerToken))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/folders").header("Authorization", "Bearer " + editorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
        mockMvc.perform(get("/api/v1/vault").header("Authorization", "Bearer " + editorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());
        mockMvc.perform(delete("/api/v1/vault/" + editorItemId).header("Authorization", "Bearer " + editorToken))
                .andExpect(status().isNotFound());
    }

    private String mintTestToken(String ip, String email) throws Exception {
        return objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("email", email, "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
    }

    @Test
    void allTwentyRecordTypesAndLargeEncryptedAttachmentAreAccepted() throws Exception {
        String ip = "198.51.100.88";
        String token = objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "types-" + UUID.randomUUID() + "@example.com",
                                "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
        mockMvc.perform(post("/api/v1/profile/init").with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16), "kdfIterations", 600_000,
                                "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated());

        List<String> allTypes = List.of(
                "login", "card", "contact", "address", "bank_account",
                "file", "photo", "drivers_license", "birth_certificate", "database",
                "server", "health_insurance", "membership", "note", "passport",
                "identity_card", "software_license", "ssh_key", "property_file", "wifi"
        );

        List<Map<String, Object>> batchItems = allTypes.stream()
                .map(type -> Map.<String, Object>of(
                        "encryptedData", b64(type.equals("file") || type.equals("photo") ? 150_000 : 64),
                        "iv", b64(12),
                        "category", type
                ))
                .toList();

        mockMvc.perform(post("/api/v1/vault/batch")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("items", batchItems))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.importedCount").value(20));

        // Unknown record type must still be rejected
        mockMvc.perform(post("/api/v1/vault")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(64),
                                "iv", b64(12),
                                "category", "unsupported_type"
                        ))))
                .andExpect(status().isBadRequest());
    }

    @Test
    void dualLayer2faProtectsGlobalVaultAndRestrictedItemsIndependently() throws Exception {
        String token = mintToken("2fa-user-" + UUID.randomUUID() + "@example.com", List.of("USER"));
        initProfile(token);

        // Create a vault item before enabling 2FA
        MvcResult createRes = mockMvc.perform(post("/api/v1/vault")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48),
                                "iv", b64(12),
                                "category", "login"
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String itemId = objectMapper.readTree(createRes.getResponse().getContentAsString())
                .get("id").asText();

        // Layer 1: Setup & Enable Global Vault 2FA
        MvcResult setupRes = mockMvc.perform(post("/api/v1/security/2fa/setup")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andReturn();
        String globalSecret = objectMapper.readTree(setupRes.getResponse().getContentAsString())
                .get("secret").asText();
        String globalCode = totpService.generateCurrentCode(globalSecret);

        MvcResult enableRes = mockMvc.perform(post("/api/v1/security/2fa/enable")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("code", globalCode))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.recoveryCodes.length()").value(8))
                .andReturn();
        JsonNode enableJson = objectMapper.readTree(enableRes.getResponse().getContentAsString());
        String global2faToken = enableJson.get("vault2faToken").asText();
        String firstRecoveryCode = enableJson.get("recoveryCodes").get(0).asText();

        // Vault MUST reject access without X-Vault-2FA-Token (403 VAULT_2FA_REQUIRED)
        mockMvc.perform(get("/api/v1/vault")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("VAULT_2FA_REQUIRED"));

        // Replay of the same 30s TOTP code is rejected
        mockMvc.perform(post("/api/v1/security/2fa/verify")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("code", globalCode))))
                .andExpect(status().isBadRequest());

        // Single-use recovery code works and decrements remaining count from 8 -> 7
        mockMvc.perform(post("/api/v1/security/2fa/verify")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("code", firstRecoveryCode))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.verified").value(true))
                .andExpect(jsonPath("$.usedRecoveryCode").value(true))
                .andExpect(jsonPath("$.recoveryCodesRemaining").value(7));

        // Same recovery code cannot be reused
        mockMvc.perform(post("/api/v1/security/2fa/verify")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("code", firstRecoveryCode))))
                .andExpect(status().isBadRequest());

        // With valid X-Vault-2FA-Token, vault access succeeds
        mockMvc.perform(get("/api/v1/vault")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Vault-2FA-Token", global2faToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(itemId));

        // Layer 2: Setup & Enable Dedicated Per-Item 2FA on the restricted item
        MvcResult itemSetupRes = mockMvc.perform(post("/api/v1/vault/" + itemId + "/totp/setup")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Vault-2FA-Token", global2faToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("label", "Root SSH"))))
                .andExpect(status().isOk())
                .andReturn();
        String itemSecret = objectMapper.readTree(itemSetupRes.getResponse().getContentAsString())
                .get("secret").asText();
        assertThat(itemSecret).isNotEqualTo(globalSecret);

        String itemCode = totpService.generateCurrentCode(itemSecret);
        mockMvc.perform(post("/api/v1/vault/" + itemId + "/totp/enable")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Vault-2FA-Token", global2faToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("code", itemCode))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.isRestricted").value(true))
                .andExpect(jsonPath("$.itemTotpEnabled").value(true))
                .andExpect(jsonPath("$.itemTotpLabel").value("Root SSH"));

        // Global 2FA code MUST NOT unlock a dedicated item-2FA restricted item
        mockMvc.perform(put("/api/v1/vault/" + itemId + "/restriction")
                        .header("Authorization", "Bearer " + token)
                        .header("X-Vault-2FA-Token", global2faToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "restricted", false,
                                "code", globalCode
                        ))))
                .andExpect(status().isBadRequest());
    }

    @Test
    void totpRejectsExpiredAndFutureCodesByDefault() {
        String secret = totpService.generateBase32Secret();
        byte[] secretBytes = com.bonteay.service.TotpService.base32Decode(secret);
        long currentStep = Instant.now().getEpochSecond() / com.bonteay.service.TotpService.PERIOD_SECONDS;

        String expiredCode = totpService.generateTotpAtStep(secretBytes, currentStep - 1);
        String currentCode = totpService.generateTotpAtStep(secretBytes, currentStep);
        String futureCode = totpService.generateTotpAtStep(secretBytes, currentStep + 1);

        // Strict window (drift-windows = 0): expired and future codes must be rejected
        assertThat(totpService.verifyCode(secret, expiredCode, null)).isNull();
        assertThat(totpService.verifyCode(secret, futureCode, null)).isNull();

        // Current code succeeds once and cannot be replayed
        Long matched = totpService.verifyCode(secret, currentCode, null);
        assertThat(matched).isEqualTo(currentStep);
        assertThat(totpService.verifyCode(secret, currentCode, matched)).isNull();
    }

    @Test
    void scannerEndpointsRequireAuthAndHandleOfflineGracefully() throws Exception {
        // Unauthenticated requests rejected
        mockMvc.perform(get("/api/v1/scanner/status")).andExpect(status().isUnauthorized());

        String ip = "198.51.100.92";
        String token = objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "scanner-" + UUID.randomUUID() + "@example.com",
                                "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
        mockMvc.perform(post("/api/v1/profile/init")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16), "kdfIterations", 600_000,
                                "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated());

        // Status reports enabled (offline in isolated test without Python daemon running)
        mockMvc.perform(get("/api/v1/scanner/status")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(true))
                .andExpect(jsonPath("$.maxFileBytes").value(26_214_400));

        // Empty file rejected with 400
        org.springframework.mock.web.MockMultipartFile emptyFile =
                new org.springframework.mock.web.MockMultipartFile(
                        "file", "empty.txt", "text/plain", new byte[0]);
        mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .multipart("/api/v1/scanner/scan")
                        .file(emptyFile)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isBadRequest());

        // Non-empty file returns 503 SCANNER_UNAVAILABLE when Python core is offline
        org.springframework.mock.web.MockMultipartFile sample =
                new org.springframework.mock.web.MockMultipartFile(
                        "file", "invoice.exe", "application/octet-stream", "MZtest".getBytes());
        mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .multipart("/api/v1/scanner/scan")
                        .file(sample)
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isServiceUnavailable())
                .andExpect(jsonPath("$.error").value("SCANNER_UNAVAILABLE"));
    }

    @Test
    void fileStoreIsolatesUsersEncryptsOnDiskCascadesShareDeleteAndPurgesExpired() throws Exception {
        String ip = "198.51.100.91";
        String aliceToken = objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "fs-alice-" + UUID.randomUUID() + "@example.com",
                                "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
        String bobToken = objectMapper.readTree(mockMvc.perform(post("/api/v1/dev/token")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "email", "fs-bob-" + UUID.randomUUID() + "@example.com",
                                "roles", List.of("USER")))))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString()).get("accessToken").asText();
        mockMvc.perform(post("/api/v1/profile/init")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16), "kdfIterations", 600_000,
                                "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated());
        mockMvc.perform(post("/api/v1/profile/init")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + bobToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "kdfSalt", b64(16), "kdfIterations", 600_000,
                                "kdfVerifier", b64(32), "kdfVerifierIv", b64(12)))))
                .andExpect(status().isCreated());

        // 1. Alice uploads a file into her isolated per-user folder
        byte[] content = "Confidential report bytes for Bonteay File Store".getBytes();
        org.springframework.mock.web.MockMultipartFile upload =
                new org.springframework.mock.web.MockMultipartFile(
                        "file", "report.txt", "text/plain", content);
        MvcResult uploadRes = mockMvc.perform(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .multipart("/api/v1/files")
                        .file(upload)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.originalFilename").value("report.txt"))
                .andExpect(jsonPath("$.sizeBytes").value(content.length))
                .andReturn();
        String fileId = objectMapper.readTree(uploadRes.getResponse().getContentAsString()).get("id").asText();

        com.bonteay.entity.StoredFile entity = storedFileRepository.findById(fileId).orElseThrow();
        Path diskPath = tempFileStoreDir.resolve(entity.getStorageRelPath());
        assertThat(Files.exists(diskPath)).isTrue();
        // Encrypted at rest: disk bytes must NOT contain plaintext
        byte[] onDisk = Files.readAllBytes(diskPath);
        assertThat(new String(onDisk)).doesNotContain("Confidential report bytes");
        // Expires ~7 days from now
        assertThat(entity.getExpiresAt()).isAfter(Instant.now().plus(6, ChronoUnit.DAYS));
        assertThat(entity.getExpiresAt()).isBefore(Instant.now().plus(8, ChronoUnit.DAYS));

        // 2. Bob cannot list, download, or delete Alice's file
        mockMvc.perform(get("/api/v1/files")
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.files").isEmpty());
        mockMvc.perform(get("/api/v1/files/" + fileId + "/download")
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isNotFound());
        mockMvc.perform(delete("/api/v1/files/" + fileId)
                        .header("Authorization", "Bearer " + bobToken))
                .andExpect(status().isNotFound());

        // 3. Alice downloads cleanly with safe attachment + nosniff headers
        MvcResult dlRes = mockMvc.perform(get("/api/v1/files/" + fileId + "/download")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.containsString("attachment")))
                .andReturn();
        assertThat(dlRes.getResponse().getContentAsByteArray()).isEqualTo(content);

        // 4. Create a One-Time Share linked to this stored file (even requesting 30d gets capped to file's 7d!)
        MvcResult shareRes = mockMvc.perform(post("/api/v1/share")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48),
                                "iv", b64(12),
                                "expiresAt", Instant.now().plus(20, ChronoUnit.DAYS).toString(),
                                "maxViews", 2,
                                "storedFileId", fileId
                        ))))
                .andExpect(status().isCreated())
                .andReturn();
        String shareId = objectMapper.readTree(shareRes.getResponse().getContentAsString()).get("shareId").asText();

        // Active share count on file is now 1
        mockMvc.perform(get("/api/v1/files")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.files[0].activeShareCount").value(1));

        // 5. Deleting the file MUST destroy the physical file AND immediately revoke the linked One-Time Share!
        mockMvc.perform(delete("/api/v1/files/" + fileId)
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isNoContent());

        assertThat(Files.exists(diskPath)).isFalse();
        mockMvc.perform(get("/api/v1/share/" + shareId))
                .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/v1/share/mine")
                        .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isEmpty());

        // 6. Verify 7-day auto-expiry cleanup purges expired file + linked share
        org.springframework.mock.web.MockMultipartFile expUpload =
                new org.springframework.mock.web.MockMultipartFile(
                        "file", "old.txt", "text/plain", "old-data".getBytes());
        String expFileId = objectMapper.readTree(mockMvc.perform(
                        org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                                .multipart("/api/v1/files")
                                .file(expUpload)
                                .header("Authorization", "Bearer " + aliceToken))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString()).get("id").asText();
        String expShareId = objectMapper.readTree(mockMvc.perform(post("/api/v1/share")
                        .with(req -> { req.setRemoteAddr(ip); return req; })
                        .header("Authorization", "Bearer " + aliceToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "encryptedData", b64(48),
                                "iv", b64(12),
                                "expiresAt", Instant.now().plus(2, ChronoUnit.DAYS).toString(),
                                "maxViews", 1,
                                "storedFileId", expFileId
                        ))))
                .andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString()).get("shareId").asText();

        com.bonteay.entity.StoredFile expEntity = storedFileRepository.findById(expFileId).orElseThrow();
        Path expDiskPath = tempFileStoreDir.resolve(expEntity.getStorageRelPath());
        assertThat(Files.exists(expDiskPath)).isTrue();

        // Force expires_at into the past via reflection & save
        java.lang.reflect.Field expField = com.bonteay.entity.StoredFile.class.getDeclaredField("expiresAt");
        expField.setAccessible(true);
        expField.set(expEntity, Instant.now().minus(1, ChronoUnit.MINUTES));
        storedFileRepository.saveAndFlush(expEntity);

        int purged = fileStoreService.purgeExpiredFiles();
        assertThat(purged).isEqualTo(1);
        assertThat(Files.exists(expDiskPath)).isFalse();
        assertThat(storedFileRepository.findById(expFileId)).isEmpty();
        mockMvc.perform(get("/api/v1/share/" + expShareId))
                .andExpect(status().isNotFound());
    }
}
