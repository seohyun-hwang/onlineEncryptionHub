package com.example.encryptMsg.controller;

import com.example.encryptMsg.service.security.HumanHandshakeService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@Profile("!worker")
@RequestMapping("/api/handshake")
public class HumanHandshakeController {

    private final HumanHandshakeService handshakeService;

    public HumanHandshakeController(HumanHandshakeService handshakeService) {
        this.handshakeService = handshakeService;
    }

    @GetMapping("/challenge")
    public HumanHandshakeService.Challenge getChallenge(HttpServletRequest request) {
        return handshakeService.createChallenge(handshakeService.extractClientIp(request));
    }

    @PostMapping("/verify")
    public ResponseEntity<Void> verifyChallenge(
            @RequestBody VerifyRequest body,
            HttpServletRequest request) {

        String clientIp = handshakeService.extractClientIp(request);
        return handshakeService.verifyAndMintCookie(
                        clientIp,
                        body.nonce(),
                        body.issuedAt(),
                        body.signature(),
                        body.solution(),
                        body.interactedMs())
                .map(cookie -> ResponseEntity.noContent()
                        .header(HttpHeaders.SET_COOKIE, cookie.toString())
                        .<Void>build())
                .orElseGet(() -> ResponseEntity.status(HttpStatus.FORBIDDEN).build());
    }

    public record VerifyRequest(
            String nonce,
            long issuedAt,
            String signature,
            String solution,
            long interactedMs) {}
}