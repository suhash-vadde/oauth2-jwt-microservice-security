package com.suhash.security.api;

import com.suhash.security.service.OrderService;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * Admin surface. Route rule ({@code /api/admin/**} → ROLE_ADMIN) plus method
 * rules on the service — either layer alone would stop a non-admin, which is
 * the point of defence in depth.
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final OrderService orderService;

    public AdminController(OrderService orderService) {
        this.orderService = orderService;
    }

    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public List<Map<String, Object>> users() {
        // Sample directory data for the demo; a real service would call the IdP admin API.
        return List.of(
                Map.of("username", "alice", "roles", List.of("USER")),
                Map.of("username", "bob", "roles", List.of("USER")),
                Map.of("username", "admin", "roles", List.of("USER", "ADMIN")));
    }

    @DeleteMapping("/orders/{id}")
    public ResponseEntity<Void> deleteOrder(@PathVariable String id, Authentication authentication) {
        orderService.deleteOrder(id, authentication.getName());
        return ResponseEntity.noContent().build();
    }
}
