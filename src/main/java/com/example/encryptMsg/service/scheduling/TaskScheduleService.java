package com.example.encryptMsg.service.scheduling;

import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import redis.clients.jedis.Jedis;
import redis.clients.jedis.JedisPool;
import redis.clients.jedis.JedisPoolConfig;

import java.time.Instant;
import java.util.*;

@Service
public class TaskScheduleService {

    private final JedisPool pool;
    private final String appMode;

    private static final String QUEUE_PENDING = "tasks:pending";
    private static final String ZSET_IN_FLIGHT = "tasks:in_flight";
    private static final int MAX_RETRIES = 3;
    private static final long COMPLETED_TTL_SECONDS = 86_400; // 24 hours

    public TaskScheduleService(
            @Value("${REDIS_HOST:localhost}") String redisHost,
            @Value("${REDIS_PORT:6379}") int redisPort,
            @Value("${APP_MODE:api}") String appMode) {

        JedisPoolConfig poolConfig = new JedisPoolConfig();
        poolConfig.setMaxTotal(32);
        poolConfig.setMaxIdle(16);
        poolConfig.setMinIdle(4);
        poolConfig.setTestOnBorrow(true);

        // Socket timeout (10s) must exceed brpop timeout (5s)
        this.pool = new JedisPool(poolConfig, redisHost, redisPort, 10_000);
        this.appMode = appMode;
    }

    public void enqueue(String taskId, String payload) {
        try (Jedis jedis = pool.getResource()) {
            Map<String, String> data = Map.of(
                    "id", taskId,
                    "payload", payload,
                    "status", "PENDING",
                    "retries", "0"
            );
            jedis.hset("task:" + taskId, data);
            jedis.lpush(QUEUE_PENDING, taskId);
        }
    }

    public Optional<TaskRecord> claimTask(String workerId, int timeoutSeconds) {
        try (Jedis jedis = pool.getResource()) {
            List<String> popped = jedis.brpop(timeoutSeconds, QUEUE_PENDING);
            if (popped == null || popped.isEmpty()) {
                return Optional.empty();
            }

            String taskId = popped.get(1);
            long leaseExpiry = Instant.now().getEpochSecond() + 30;

            jedis.zadd(ZSET_IN_FLIGHT, leaseExpiry, taskId);
            jedis.hset("task:" + taskId, Map.of(
                    "status", "IN_PROGRESS",
                    "worker", workerId
            ));

            Map<String, String> details = jedis.hgetAll("task:" + taskId);
            return Optional.of(new TaskRecord(taskId, details.get("payload")));
        }
    }

    public void completeTask(String taskId, String result) {
        try (Jedis jedis = pool.getResource()) {
            jedis.zrem(ZSET_IN_FLIGHT, taskId);
            jedis.hset("task:" + taskId, Map.of(
                    "status", "COMPLETED",
                    "result", result
            ));
            jedis.expire("task:" + taskId, COMPLETED_TTL_SECONDS);
        }
    }

    public Optional<Map<String, String>> getTaskStatus(String taskId) {
        try (Jedis jedis = pool.getResource()) {
            Map<String, String> data = jedis.hgetAll("task:" + taskId);
            return data.isEmpty() ? Optional.empty() : Optional.of(data);
        }
    }

    @Scheduled(fixedRate = 10000)
    public void reclaimTimedOutTasks() {
        if (!"api".equalsIgnoreCase(appMode)) return;

        long now = Instant.now().getEpochSecond();
        try (Jedis jedis = pool.getResource()) {
            List<String> expiredTasks = jedis.zrangeByScore(ZSET_IN_FLIGHT, 0, now);
            for (String taskId : expiredTasks) {
                // Atomic check: only proceed if this call actually claimed the expired lease
                if (jedis.zrem(ZSET_IN_FLIGHT, taskId) != 1) {
                    continue;
                }

                long retries = jedis.hincrBy("task:" + taskId, "retries", 1);
                if (retries > MAX_RETRIES) {
                    System.err.printf("[Reaper] Task %s exceeded max retries. Marking FAILED.%n", taskId);
                    jedis.hset("task:" + taskId, "status", "FAILED");
                    jedis.expire("task:" + taskId, COMPLETED_TTL_SECONDS);
                } else {
                    System.out.printf("[Reaper] Lease expired for task %s (attempt %d). Re-enqueuing.%n", taskId, retries);
                    jedis.hset("task:" + taskId, "status", "PENDING");
                    jedis.rpush(QUEUE_PENDING, taskId);
                }
            }
        }
    }

    @PreDestroy
    public void shutdown() {
        pool.close();
    }

    public record TaskRecord(String id, String payload) {}
}