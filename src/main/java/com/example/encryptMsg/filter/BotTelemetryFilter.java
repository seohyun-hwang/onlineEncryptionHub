package com.example.encryptMsg.filter;

import com.example.encryptMsg.grpc.BotClassifierGrpc;
import com.example.encryptMsg.grpc.PredictionResult;
import com.example.encryptMsg.grpc.SessionTelemetry;
import com.example.encryptMsg.model.Telemetry;
import com.example.encryptMsg.repository.TelemetryRepo;
import com.example.encryptMsg.service.security.HumanHandshakeService;
import com.example.encryptMsg.service.telemetry.TelemetryCalculationService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

@Component
@Profile("!worker")
@ConditionalOnProperty(name = "APP_MODE", havingValue = "api", matchIfMissing = true)
public class BotTelemetryFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(BotTelemetryFilter.class);

    private final TelemetryCalculationService calculator;
    private final TelemetryRepo telemetryRepository;
    private final BotClassifierGrpc.BotClassifierBlockingStub classifierStub;
    private final HumanHandshakeService handshakeService;

    public BotTelemetryFilter(
            TelemetryCalculationService calculationService,
            TelemetryRepo telemetryRepository,
            BotClassifierGrpc.BotClassifierBlockingStub classifierStub,
            HumanHandshakeService handshakeService) {
        this.calculator = calculationService;
        this.telemetryRepository = telemetryRepository;
        this.classifierStub = classifierStub;
        this.handshakeService = handshakeService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI();
        return "OPTIONS".equalsIgnoreCase(request.getMethod())
                || path.equals("/")
                || path.equals("/index.html")
                || path.equals("/favicon.svg")
                || path.equals("/favicon.ico")
                || path.startsWith("/assets/")
                || path.startsWith("/actuator")
                || path.startsWith("/api/handshake/");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        CachedBodyRequestWrapper wrappedRequest = new CachedBodyRequestWrapper(request);
        String clientIp = handshakeService.extractClientIp(wrappedRequest);

        TelemetryCalculationService.TelemetrySnapshot snapshot = calculator.recordAndCalculate(
                clientIp,
                wrappedRequest.getRequestURI(),
                wrappedRequest.getQueryString(),
                wrappedRequest.getBodyAsString()
        );

        // 1. Persist features + immediate honeypot label; verified humans are promoted by Gate 2
        Boolean groundTruthLabel = resolveTrainingLabel(snapshot);
        boolean humanVerified = handshakeService.hasValidCookie(wrappedRequest, clientIp);

        try {
            telemetryRepository.save(new Telemetry(
                    clientIp,
                    snapshot.requestRate(),
                    snapshot.timeVariance(),
                    snapshot.invalidPathRatio(),
                    snapshot.payloadEntropy(),
                    groundTruthLabel,
                    humanVerified
            ));
        } catch (Exception e) {
            log.warn("Failed to persist telemetry row, continuing request: {}", e.getMessage());
        }

        // 2. Call Python gRPC classifier (fail-open with 150ms deadline)
        try {
            SessionTelemetry grpcRequest = SessionTelemetry.newBuilder()
                    .setRequestRate(snapshot.requestRate())
                    .setTimeVariance(snapshot.timeVariance())
                    .setInvalidPathRatio(snapshot.invalidPathRatio())
                    .setPayloadEntropy(snapshot.payloadEntropy())
                    .build();

            PredictionResult verdict = classifierStub
                    .withDeadlineAfter(150, TimeUnit.MILLISECONDS)
                    .classifyTraffic(grpcRequest);

            wrappedRequest.setAttribute("bot.detected", verdict.getIsBot());
            wrappedRequest.setAttribute("bot.confidence", verdict.getConfidence());

            if (verdict.getIsBot() && verdict.getConfidence() >= 0.90) {
                response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
                response.setContentType("application/json");
                response.getWriter().write("{\"error\":\"Automated traffic blocked\"}");
                return;
            }
        } catch (Exception e) {
            log.warn("gRPC classifier unavailable, failing open: {}", e.getMessage());
        }

        filterChain.doFilter(wrappedRequest, response);
    }

    private Boolean resolveTrainingLabel(TelemetryCalculationService.TelemetrySnapshot snapshot) {
        return snapshot.honeypotHit() ? Boolean.TRUE : null;
    }
}