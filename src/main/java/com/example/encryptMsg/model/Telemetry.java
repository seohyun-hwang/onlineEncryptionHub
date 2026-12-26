package com.example.encryptMsg.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "session_telemetry")
public class Telemetry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "client_ip", length = 64)
    private String clientIp;

    @Column(name = "request_rate", nullable = false)
    private double requestRate;

    @Column(name = "time_variance", nullable = false)
    private double timeVariance;

    @Column(name = "invalid_path_ratio", nullable = false)
    private double invalidPathRatio;

    @Column(name = "payload_entropy", nullable = false)
    private double payloadEntropy;

    // Ground-truth label for training (null if unknown)
    @Column(name = "is_bot")
    private Boolean isBot;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "human_verified", nullable = false)
    private boolean humanVerified = false;

    protected Telemetry() {}

    public Telemetry(
            String clientIp,
            double requestRate,
            double timeVariance,
            double invalidPathRatio,
            double payloadEntropy,
            Boolean isBot,
            boolean humanVerified) {
        this.clientIp = clientIp;
        this.requestRate = requestRate;
        this.timeVariance = timeVariance;
        this.invalidPathRatio = invalidPathRatio;
        this.payloadEntropy = payloadEntropy;
        this.isBot = isBot;
        this.humanVerified = humanVerified;
        this.createdAt = Instant.now();
    }
}