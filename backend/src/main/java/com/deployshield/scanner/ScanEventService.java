package com.deployshield.scanner;

import com.deployshield.config.ScannerProperties;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import org.springframework.http.MediaType;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Service
public class ScanEventService {

    private final ScanEventRepository scanEventRepository;
    private final ScannerProperties scannerProperties;
    private final TransactionTemplate txNew;

    private final ConcurrentHashMap<UUID, CopyOnWriteArrayList<SseEmitter>> subscribers = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, AtomicLong> sequenceCounters = new ConcurrentHashMap<>();

    public ScanEventService(
            ScanEventRepository scanEventRepository,
            ScannerProperties scannerProperties,
            PlatformTransactionManager transactionManager
    ) {
        this.scanEventRepository = scanEventRepository;
        this.scannerProperties = scannerProperties;
        this.txNew = new TransactionTemplate(transactionManager);
        this.txNew.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    public ScanEventDto emit(
            UUID scanId,
            UUID organizationId,
            ScanEventType type,
            String stage,
            Integer progress,
            String message,
            UUID findingId
    ) {
        AtomicLong counter = sequenceCounters.computeIfAbsent(
                scanId,
                id -> new AtomicLong(scanEventRepository.findMaxSequenceNum(id))
        );
        long seq = counter.incrementAndGet();
        if (!type.isTerminal() && seq >= scannerProperties.maxSseEventsPerScan()) {
            return null;
        }

        String safeMessage = sanitizeMessage(message);
        Instant now = Instant.now();

        ScanEventEntity entity = txNew.execute(status -> scanEventRepository.saveAndFlush(
                new ScanEventEntity(
                        scanId,
                        organizationId,
                        seq,
                        type,
                        truncate(stage, 64),
                        progress,
                        safeMessage,
                        findingId,
                        now
                )
        ));
        if (entity == null) {
            return null;
        }
        ScanEventDto dto = ScanEventDto.from(entity);
        broadcast(scanId, seq, dto, type.isTerminal());
        return dto;
    }

    public SseEmitter subscribe(UUID scanId, ScanLifecycleState currentState, Long lastEventId) {
        SseEmitter emitter = new SseEmitter(300_000L);
        long replayAfter = lastEventId != null ? Math.max(0L, lastEventId) : 0L;

        List<ScanEventEntity> missed = scanEventRepository
                .findAllByScanIdAndSequenceNumGreaterThanOrderBySequenceNumAsc(scanId, replayAfter);

        boolean terminalReplayed = false;
        for (ScanEventEntity ev : missed) {
            try {
                emitter.send(SseEmitter.event()
                        .id(Long.toString(ev.getSequenceNum()))
                        .data(ScanEventDto.from(ev), MediaType.APPLICATION_JSON));
                if (ev.getEventType().isTerminal()) {
                    terminalReplayed = true;
                }
            } catch (IOException ex) {
                emitter.complete();
                return emitter;
            }
        }

        if (terminalReplayed || currentState.isTerminal()) {
            emitter.complete();
            return emitter;
        }

        CopyOnWriteArrayList<SseEmitter> list = subscribers.computeIfAbsent(scanId, ignored -> new CopyOnWriteArrayList<>());
        list.add(emitter);
        Runnable cleanup = () -> removeEmitter(scanId, emitter);
        emitter.onCompletion(cleanup);
        emitter.onTimeout(() -> {
            cleanup.run();
            emitter.complete();
        });
        emitter.onError(ex -> cleanup.run());
        return emitter;
    }

    @Scheduled(fixedDelay = 15_000)
    public void sendHeartbeats() {
        for (Map.Entry<UUID, CopyOnWriteArrayList<SseEmitter>> entry : subscribers.entrySet()) {
            UUID scanId = entry.getKey();
            List<SseEmitter> dead = new ArrayList<>();
            for (SseEmitter emitter : entry.getValue()) {
                try {
                    emitter.send(SseEmitter.event().comment("keepalive"));
                } catch (Exception ex) {
                    dead.add(emitter);
                }
            }
            for (SseEmitter d : dead) {
                removeEmitter(scanId, d);
            }
        }
    }

    private void broadcast(UUID scanId, long seq, ScanEventDto dto, boolean terminal) {
        CopyOnWriteArrayList<SseEmitter> list = subscribers.get(scanId);
        if (list == null || list.isEmpty()) {
            if (terminal) {
                sequenceCounters.remove(scanId);
            }
            return;
        }
        List<SseEmitter> toRemove = new ArrayList<>();
        for (SseEmitter emitter : list) {
            try {
                emitter.send(SseEmitter.event()
                        .id(Long.toString(seq))
                        .data(dto, MediaType.APPLICATION_JSON));
                if (terminal) {
                    emitter.complete();
                    toRemove.add(emitter);
                }
            } catch (Exception ex) {
                toRemove.add(emitter);
            }
        }
        if (terminal) {
            subscribers.remove(scanId);
            sequenceCounters.remove(scanId);
        } else if (!toRemove.isEmpty()) {
            toRemove.forEach(e -> removeEmitter(scanId, e));
        }
    }

    private void removeEmitter(UUID scanId, SseEmitter emitter) {
        CopyOnWriteArrayList<SseEmitter> list = subscribers.get(scanId);
        if (list != null) {
            list.remove(emitter);
            if (list.isEmpty()) {
                subscribers.remove(scanId, list);
            }
        }
    }

    private static String sanitizeMessage(String raw) {
        if (raw == null) {
            return null;
        }
        String clean = raw.replaceAll("[\\r\\n]+", " ").trim();
        return truncate(clean, 390);
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() <= max ? s : s.substring(0, max);
    }
}
