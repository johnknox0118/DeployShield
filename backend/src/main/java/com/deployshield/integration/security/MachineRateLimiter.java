package com.deployshield.integration.security;

import java.time.Instant;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;
import org.springframework.stereotype.Component;

/**
 * Fixed 60-second sliding-window rate limiter keyed by integration/credential/IP
 * preventing unauthenticated token brute forcing and webhook spam.
 */
@Component
public class MachineRateLimiter {

    private final IntegrationProperties properties;
    private final ConcurrentHashMap<String, Deque<Long>> windows = new ConcurrentHashMap<>();

    public MachineRateLimiter(IntegrationProperties properties) {
        this.properties = properties;
    }

    public boolean tryAcquire(String bucketKey) {
        long nowMs = Instant.now().toEpochMilli();
        long cutoff = nowMs - 60_000L;
        int limit = properties.rateLimitPerMinute();
        Deque<Long> deque = windows.computeIfAbsent(bucketKey, k -> new ConcurrentLinkedDeque<>());
        synchronized (deque) {
            while (!deque.isEmpty() && deque.peekFirst() < cutoff) {
                deque.pollFirst();
            }
            if (deque.size() >= limit) {
                return false;
            }
            deque.addLast(nowMs);
            return true;
        }
    }
}
