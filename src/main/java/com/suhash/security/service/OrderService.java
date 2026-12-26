package com.suhash.security.service;

import com.suhash.security.domain.Order;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Business layer carrying the fine-grained authorisation rules.
 *
 * <p>Method security lives here — not only on controllers — so the rules hold
 * no matter which entry point (REST today, a message listener or another
 * controller tomorrow) reaches the service. Scopes gate <em>capability</em>;
 * the ownership check gates <em>which objects</em> that capability applies to.
 */
@Service
public class OrderService {

    private static final Logger log = LoggerFactory.getLogger(OrderService.class);

    private final Map<String, Order> orders = new ConcurrentHashMap<>(Map.of(
            "ord-1001", new Order("ord-1001", "alice", "Mechanical keyboard", 1,
                    new BigDecimal("129.99"), "CONFIRMED"),
            "ord-1002", new Order("ord-1002", "bob", "USB-C dock", 2,
                    new BigDecimal("189.50"), "SHIPPED")));

    @PreAuthorize("hasAuthority('SCOPE_orders.read')")
    public Order getOrder(String id, String subject, boolean admin) {
        Order order = orders.get(id);
        if (order == null) {
            throw new NoSuchElementException("Order " + id + " not found");
        }
        // Broken object-level authorisation (IDOR) defence: a valid token and
        // the right scope are not enough — the object must belong to you.
        if (!admin && !order.owner().equals(subject)) {
            log.warn("Ownership denial: subject={} tried to read order={} owned by another user",
                    subject, id);
            throw new AccessDeniedException("Order does not belong to the caller");
        }
        return order;
    }

    @PreAuthorize("hasAuthority('SCOPE_orders.read')")
    public List<Order> listOrders(String subject, boolean admin) {
        return orders.values().stream()
                .filter(o -> admin || o.owner().equals(subject))
                .sorted((a, b) -> a.id().compareTo(b.id()))
                .toList();
    }

    @PreAuthorize("hasAuthority('SCOPE_orders.write')")
    public Order createOrder(String subject, String item, int quantity, BigDecimal amount) {
        Order order = new Order("ord-" + UUID.randomUUID().toString().substring(0, 8),
                subject, item, quantity, amount, "CREATED");
        orders.put(order.id(), order);
        log.info("Order created id={} owner={}", order.id(), subject);
        return order;
    }

    /**
     * Destructive admin action: needs the ADMIN role <em>and</em> a write
     * scope, so a read-only admin token (e.g. minted for a support dashboard)
     * cannot delete data.
     */
    @PreAuthorize("hasRole('ADMIN') and hasAuthority('SCOPE_orders.write')")
    public void deleteOrder(String id, String subject) {
        if (orders.remove(id) == null) {
            throw new NoSuchElementException("Order " + id + " not found");
        }
        log.warn("AUDIT-ADMIN action=delete-order order={} subject={}", id, subject);
    }
}
