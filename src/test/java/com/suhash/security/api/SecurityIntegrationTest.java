package com.suhash.security.api;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * End-to-end security tests in the {@code demo} profile: tokens are really
 * signed (ephemeral RSA key) and really validated by the resource-server
 * filter chain — signature, issuer, audience, expiry, claims mapping,
 * method security, and ownership all run for real.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("demo")
@TestPropertySource(properties = {
        "app.security.rate-limit.capacity=1000",
        "app.security.rate-limit.refill-tokens=1000"
})
class SecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper objectMapper = new ObjectMapper();

    private String demoToken(String username) throws Exception {
        MvcResult result = mockMvc.perform(post("/demo/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("accessToken").asText();
    }

    @Test
    void publicEndpointNeedsNoToken() throws Exception {
        mockMvc.perform(get("/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void protectedEndpointWithoutTokenIs401ProblemDetail() throws Exception {
        mockMvc.perform(get("/api/profile"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith("application/problem+json"))
                .andExpect(jsonPath("$.title").value("Unauthorized"))
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void garbageTokenIs401Not500() throws Exception {
        mockMvc.perform(get("/api/profile").header("Authorization", "Bearer not-a-jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void aliceTokenMapsToUserRoleAndReadScope() throws Exception {
        mockMvc.perform(get("/api/profile")
                        .header("Authorization", "Bearer " + demoToken("alice")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"))
                .andExpect(jsonPath("$.audience").value(hasItem("orders-api")))
                .andExpect(jsonPath("$.authorities").value(
                        containsInAnyOrder("ROLE_USER", "SCOPE_orders.read")))
                .andExpect(header().exists("X-Request-Id"))
                .andExpect(header().exists("X-RateLimit-Limit"));
    }

    @Test
    void aliceCanReadHerOwnOrder() throws Exception {
        mockMvc.perform(get("/api/orders/ord-1001")
                        .header("Authorization", "Bearer " + demoToken("alice")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.owner").value("alice"));
    }

    @Test
    void aliceCannotReadBobsOrder() throws Exception {
        // Valid token + right scope, wrong owner: object-level authorisation.
        mockMvc.perform(get("/api/orders/ord-1002")
                        .header("Authorization", "Bearer " + demoToken("alice")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.title").value("Forbidden"));
    }

    @Test
    void readOnlyScopeCannotCreateOrders() throws Exception {
        mockMvc.perform(post("/api/orders")
                        .header("Authorization", "Bearer " + demoToken("alice"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"item\":\"Mouse\",\"quantity\":1,\"amount\":49.99}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void writeScopeCanCreateOrders() throws Exception {
        mockMvc.perform(post("/api/orders")
                        .header("Authorization", "Bearer " + demoToken("bob"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"item\":\"Mouse\",\"quantity\":1,\"amount\":49.99}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.owner").value("bob"))
                .andExpect(jsonPath("$.status").value("CREATED"));
    }

    @Test
    void validationFailureIs400ProblemDetail() throws Exception {
        mockMvc.perform(post("/api/orders")
                        .header("Authorization", "Bearer " + demoToken("bob"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"item\":\"\",\"quantity\":0,\"amount\":-1}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.title").value("Validation failed"))
                .andExpect(jsonPath("$.errors").isArray());
    }

    @Test
    void nonAdminCannotReachAdminEndpoints() throws Exception {
        mockMvc.perform(get("/api/admin/users")
                        .header("Authorization", "Bearer " + demoToken("alice")))
                .andExpect(status().isForbidden());
    }

    @Test
    void adminCanListUsersAndDeleteOrders() throws Exception {
        String admin = demoToken("admin");
        mockMvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].username").value("alice"));

        // Create a throwaway order as bob, then delete it as admin.
        MvcResult created = mockMvc.perform(post("/api/orders")
                        .header("Authorization", "Bearer " + demoToken("bob"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"item\":\"Cable\",\"quantity\":1,\"amount\":9.99}"))
                .andExpect(status().isCreated())
                .andReturn();
        String orderId = objectMapper.readTree(created.getResponse().getContentAsString())
                .get("id").asText();

        mockMvc.perform(delete("/api/admin/orders/" + orderId)
                        .header("Authorization", "Bearer " + admin))
                .andExpect(status().isNoContent());
    }

    @Test
    void unknownDemoUserIs400() throws Exception {
        mockMvc.perform(post("/demo/token")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"mallory\"}"))
                .andExpect(status().isBadRequest());
    }

    /**
     * The other standard testing style: {@code jwt()} post-processor injects a
     * mock authentication without signing anything. Useful for controller
     * tests; the tests above cover the real validation path.
     */
    @Test
    void mockJwtPostProcessorAlsoWorks() throws Exception {
        mockMvc.perform(get("/api/profile").with(jwt()
                        .jwt(j -> j.subject("carol").claim("preferred_username", "carol"))
                        .authorities(() -> "ROLE_USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("carol"));
    }
}
