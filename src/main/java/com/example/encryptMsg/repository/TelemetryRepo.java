package com.example.encryptMsg.repository;

import com.example.encryptMsg.model.Telemetry;
import jakarta.transaction.Transactional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

public interface TelemetryRepo extends JpaRepository<Telemetry, Long> {

    @Modifying
    @Transactional
    @Query(value = """
        UPDATE session_telemetry t
        SET is_bot = FALSE
        WHERE t.is_bot IS NULL
          AND t.human_verified = TRUE
          AND t.created_at < NOW() - INTERVAL '5 minutes'
          AND t.invalid_path_ratio < 0.2
          AND NOT EXISTS (
              SELECT 1
              FROM session_telemetry b
              WHERE b.client_ip = t.client_ip
                AND b.is_bot = TRUE
                AND b.created_at BETWEEN t.created_at - INTERVAL '15 minutes'
                                     AND t.created_at + INTERVAL '15 minutes'
          )
        """, nativeQuery = true)
    int labelVerifiedHumanSessions();
}