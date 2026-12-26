package com.suhash.security.domain;

import java.math.BigDecimal;

/** Sample aggregate. In-memory only — persistence is not the point of this demo. */
public record Order(String id, String owner, String item, int quantity,
                    BigDecimal amount, String status) {
}
