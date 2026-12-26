package com.suhash.security.error;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;

import java.io.IOException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Writes RFC 9457 Problem Details JSON from servlet filters / security
 * handlers, where Spring MVC's {@code ProblemDetail} support is not in play.
 * One error shape everywhere (401, 403, 429 from filters; 400, 403, 404 from
 * controllers) means API clients need exactly one error parser.
 */
public final class ProblemResponses {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private ProblemResponses() {
    }

    public static void write(HttpServletResponse response, int status, String title,
                             String detail, String path) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", "https://example.com/problems/" + title.toLowerCase().replace(' ', '-'));
        body.put("title", title);
        body.put("status", status);
        body.put("detail", detail);
        body.put("instance", path);
        body.put("timestamp", Instant.now().toString());

        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        MAPPER.writeValue(response.getOutputStream(), body);
    }
}
