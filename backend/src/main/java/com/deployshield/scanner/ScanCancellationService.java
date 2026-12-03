package com.deployshield.scanner;

import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.stereotype.Service;

@Service
public class ScanCancellationService {

    private final ConcurrentHashMap<UUID, AtomicBoolean> flags = new ConcurrentHashMap<>();

    public void register(UUID scanId) {
        flags.put(scanId, new AtomicBoolean(false));
    }

    public void requestCancellation(UUID scanId) {
        flags.computeIfAbsent(scanId, ignored -> new AtomicBoolean(true)).set(true);
    }

    public boolean isCancellationRequested(UUID scanId) {
        AtomicBoolean flag = flags.get(scanId);
        return flag != null && flag.get();
    }

    public void clear(UUID scanId) {
        flags.remove(scanId);
    }
}
