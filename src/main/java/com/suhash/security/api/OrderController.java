package com.suhash.security.api;

import com.suhash.security.domain.Order;
import com.suhash.security.service.OrderService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.math.BigDecimal;
import java.util.List;

/**
 * Order endpoints. Authorisation is enforced in {@link OrderService}
 * (method security + ownership); the controller only adapts HTTP &lt;-&gt; service
 * and passes the authenticated identity explicitly — never a user id from the
 * request body, which a caller could forge.
 */
@RestController
@RequestMapping("/api/orders")
public class OrderController {

    private final OrderService orderService;

    public OrderController(OrderService orderService) {
        this.orderService = orderService;
    }

    public record CreateOrderRequest(
            @NotBlank String item,
            @Positive int quantity,
            @NotNull @Positive BigDecimal amount) {
    }

    @GetMapping
    public List<Order> list(Authentication authentication) {
        return orderService.listOrders(authentication.getName(), isAdmin(authentication));
    }

    @GetMapping("/{id}")
    public Order get(@PathVariable String id, Authentication authentication) {
        return orderService.getOrder(id, authentication.getName(), isAdmin(authentication));
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public Order create(@Valid @RequestBody CreateOrderRequest request,
                        Authentication authentication) {
        return orderService.createOrder(authentication.getName(),
                request.item(), request.quantity(), request.amount());
    }

    private boolean isAdmin(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch("ROLE_ADMIN"::equals);
    }
}
