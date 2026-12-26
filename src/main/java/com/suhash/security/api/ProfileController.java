package com.suhash.security.api;

import com.suhash.security.config.JwtAuthoritiesConverter;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * "Who does this token say I am?" — echoes the validated claims and the
 * authorities they mapped to. The fastest way to debug an IdP integration:
 * if an authority is missing here, the claim shape is wrong upstream.
 */
@RestController
@RequestMapping("/api")
public class ProfileController {

    public record ProfileResponse(String subject, String username, String email,
                                  List<String> audience, List<String> authorities) {
    }

    @GetMapping("/profile")
    public ProfileResponse profile(@AuthenticationPrincipal Jwt jwt, Authentication authentication) {
        return new ProfileResponse(
                jwt.getSubject(),
                jwt.getClaimAsString("preferred_username"),
                jwt.getClaimAsString("email"),
                jwt.getAudience(),
                JwtAuthoritiesConverter.names(authentication.getAuthorities()));
    }
}
