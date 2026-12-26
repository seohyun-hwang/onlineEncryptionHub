package com.example.encryptMsg.service.security;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

@Service
@Profile("!worker")
public class HumanHandshakeService {

    public static final String COOKIE_NAME = "human_verified";

    private static final int CHALLENGE_TTL_SECONDS = 60;
    private static final long COOKIE_TTL_SECONDS = 1800; // 30 minutes
    private static final int POW_DIFFICULTY = 3;         // 3 leading hex zeros (~4,096 hashes)
    private static final long MIN_INTERACTION_MS = 150;

    private final byte[] secretKey;
    private final boolean cookieSecure;
    private final SecureRandom secureRandom = new SecureRandom();

    public HumanHandshakeService(
            @Value("${HUMAN_HANDSHAKE_SECRET:dev-only-replace-with-32-byte-secret}") String secret,
            @Value("${HUMAN_COOKIE_SECURE:false}") boolean cookieSecure) {
        this.secretKey = secret.getBytes(StandardCharsets.UTF_8);
        this.cookieSecure = cookieSecure;
    }

    public Challenge createChallenge(String clientIp) {
        byte[] nonceBytes = new byte[16];
        secureRandom.nextBytes(nonceBytes);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(nonceBytes);
        long issuedAt = Instant.now().getEpochSecond();
        String sig = hmacSign("ch|" + nonce + "|" + issuedAt + "|" + clientIp);
        return new Challenge(nonce, issuedAt, POW_DIFFICULTY, sig);
    }

    public Optional<ResponseCookie> verifyAndMintCookie(
            String clientIp,
            String nonce,
            long issuedAt,
            String signature,
            String solution,
            long interactedMs) {

        if (nonce == null || signature == null || solution == null || interactedMs < MIN_INTERACTION_MS) {
            return Optional.empty();
        }

        long now = Instant.now().getEpochSecond();
        if (issuedAt > now + 5 || (now - issuedAt) > CHALLENGE_TTL_SECONDS) {
            return Optional.empty();
        }

        String expectedSig = hmacSign("ch|" + nonce + "|" + issuedAt + "|" + clientIp);
        if (!constantTimeEquals(expectedSig, signature)) {
            return Optional.empty();
        }

        if (!meetsDifficulty(nonce + ":" + solution, POW_DIFFICULTY)) {
            return Optional.empty();
        }

        long expiresAt = now + COOKIE_TTL_SECONDS;
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString((clientIp + "|" + expiresAt).getBytes(StandardCharsets.UTF_8));
        String token = payload + "." + hmacSign("ck|" + payload);

        ResponseCookie cookie = ResponseCookie.from(COOKIE_NAME, token)
                .httpOnly(true)
                .secure(cookieSecure)
                .sameSite("Lax")
                .path("/")
                .maxAge(COOKIE_TTL_SECONDS)
                .build();

        return Optional.of(cookie);
    }

    public boolean hasValidCookie(HttpServletRequest request, String clientIp) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return false;
        }
        for (Cookie cookie : cookies) {
            if (COOKIE_NAME.equals(cookie.getName())) {
                return verifyCookieToken(cookie.getValue(), clientIp);
            }
        }
        return false;
    }

    public boolean verifyCookieToken(String token, String clientIp) {
        if (token == null || token.isBlank()) {
            return false;
        }
        String[] parts = token.split("\\.");
        if (parts.length != 2) {
            return false;
        }

        String payloadB64 = parts[0];
        String expectedSig = hmacSign("ck|" + payloadB64);
        if (!constantTimeEquals(expectedSig, parts[1])) {
            return false;
        }

        try {
            String decoded = new String(Base64.getUrlDecoder().decode(payloadB64), StandardCharsets.UTF_8);
            int sep = decoded.lastIndexOf('|');
            if (sep <= 0) {
                return false;
            }
            String signedIp = decoded.substring(0, sep);
            long expiresAt = Long.parseLong(decoded.substring(sep + 1));
            return signedIp.equals(clientIp) && expiresAt > Instant.now().getEpochSecond();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }

    private boolean meetsDifficulty(String input, int leadingHexZeros) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            String hex = HexFormat.of().formatHex(hash);
            for (int i = 0; i < leadingHexZeros; i++) {
                if (hex.charAt(i) != '0') {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private String hmacSign(String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secretKey, "HmacSHA256"));
            byte[] raw = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 signing failed", e);
        }
    }

    private boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8)
        );
    }

    public record Challenge(String nonce, long issuedAt, int difficulty, String signature) {}
}