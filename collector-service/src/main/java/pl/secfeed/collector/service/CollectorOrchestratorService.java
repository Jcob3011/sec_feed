package pl.secfeed.collector.service;

import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import pl.secfeed.collector.config.CollectorConfig;
import pl.secfeed.collector.dto.CollectorDtos.*;
import pl.secfeed.collector.model.FeedSourceEntity;
import pl.secfeed.collector.repository.FeedSourceRepository;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Service
public class CollectorOrchestratorService {

    private static final Logger log = LoggerFactory.getLogger(CollectorOrchestratorService.class);

    private final FeedFetcherService fetcherService;
    private final FeedSourceRepository sourceRepository;
    private final RabbitTemplate rabbitTemplate;
    private final CircuitBreakerRegistry circuitBreakerRegistry;

    private final Map<String, SourceStatus> statusMap = new ConcurrentHashMap<>();
    private final AtomicInteger simCounter = new AtomicInteger(1001);

    public CollectorOrchestratorService(FeedFetcherService fetcherService,
                                        FeedSourceRepository sourceRepository,
                                        RabbitTemplate rabbitTemplate,
                                        CircuitBreakerRegistry circuitBreakerRegistry) {
        this.fetcherService = fetcherService;
        this.sourceRepository = sourceRepository;
        this.rabbitTemplate = rabbitTemplate;
        this.circuitBreakerRegistry = circuitBreakerRegistry;
    }

    @PostConstruct
    public void initDefaultSources() {
        if (sourceRepository.count() == 0) {
            sourceRepository.saveAll(List.of(
                    new FeedSourceEntity("CERT_PL", "CERT Polska (NASK)", "https://cert.pl/rss.xml",
                            "RSS", "CERT Polska", "cert.pl,nask,polska", true, true),
                    new FeedSourceEntity("CISA_KEV", "CISA Known Exploited Vulnerabilities",
                            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                            "CISA_KEV_JSON", "CISA", "cisa,kev", true, true),
                    new FeedSourceEntity("SEKURAK", "Sekurak Security News", "https://sekurak.pl/feed/",
                            "RSS", "Sekurak", "sekurak,polska,security", true, true),
                    new FeedSourceEntity("THN", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews",
                            "RSS", "The Hacker News", "thn,threat-intel", true, true)
            ));
        }
        for (FeedSourceEntity s : sourceRepository.findAll()) {
            statusMap.putIfAbsent(s.getId(), toStatus(s, "READY", 0, null, null));
        }
    }

    @Scheduled(fixedDelayString = "${secfeed.collector.sync-interval-ms:900000}",
            initialDelayString = "${secfeed.collector.initial-delay-ms:60000}")
    public void scheduledSync() {
        log.info("Running scheduled feed synchronization...");
        syncSources(null);
    }

    public SourceStatus addSource(CreateSourceRequest req) {
        String code = req.id().trim().toUpperCase().replaceAll("[^A-Z0-9_]+", "_");
        if (code.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid source code");
        }
        if (sourceRepository.existsById(code)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Source already exists: " + code);
        }
        String url = req.url().trim();
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "URL must start with http:// or https://");
        }
        String format = (req.format() == null || req.format().isBlank()) ? "RSS" : req.format().trim().toUpperCase();
        String vendor = (req.defaultVendor() == null || req.defaultVendor().isBlank()) ? req.name().trim() : req.defaultVendor().trim();
        String tags = (req.defaultTags() == null || req.defaultTags().isBlank()) ? code.toLowerCase() : req.defaultTags().trim();

        FeedSourceEntity saved = sourceRepository.save(
                new FeedSourceEntity(code, req.name().trim(), url, format, vendor, tags, true, false));
        SourceStatus st = toStatus(saved, "READY", 0, null, null);
        statusMap.put(saved.getId(), st);
        return st;
    }

    public SourceStatus toggleSource(String id) {
        FeedSourceEntity entity = sourceRepository.findById(id.trim().toUpperCase())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Source not found: " + id));
        entity.setEnabled(!entity.isEnabled());
        FeedSourceEntity saved = sourceRepository.save(entity);
        SourceStatus prev = statusMap.get(saved.getId());
        SourceStatus updated = toStatus(saved,
                prev != null ? prev.lastStatus() : "READY",
                prev != null ? prev.lastFetchedCount() : 0,
                prev != null ? prev.lastSyncAt() : null,
                prev != null ? prev.lastError() : null);
        statusMap.put(saved.getId(), updated);
        return updated;
    }

    public void deleteSource(String id) {
        String code = id.trim().toUpperCase();
        if (!sourceRepository.existsById(code)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Source not found: " + id);
        }
        sourceRepository.deleteById(code);
        statusMap.remove(code);
    }

    public SyncSummary syncSources(String sourceId) {
        List<FeedSourceEntity> all = sourceRepository.findAll();
        List<FeedSourceEntity> targets = (sourceId == null || sourceId.isBlank())
                ? all
                : all.stream().filter(s -> s.getId().equalsIgnoreCase(sourceId.trim())).toList();

        int published = 0;
        for (FeedSourceEntity entity : targets) {
            if (!entity.isEnabled()) continue;
            FeedSource source = toDto(entity);
            try {
                List<VulnerabilityEvent> events = fetcherService.fetchFromSource(source);
                for (VulnerabilityEvent ev : events) {
                    publishEvent(ev);
                    published++;
                }
                String st = events.isEmpty() ? "FALLBACK_OR_EMPTY" : "OK";
                statusMap.put(entity.getId(), toStatus(entity, st, events.size(), Instant.now(),
                        events.isEmpty() ? "No entries returned or fallback triggered" : null));
            } catch (Exception ex) {
                log.error("Sync failed for source [{}]: {}", entity.getId(), ex.getMessage());
                statusMap.put(entity.getId(), toStatus(entity, "ERROR", 0, Instant.now(), ex.getMessage()));
            }
        }

        return new SyncSummary(Instant.now(), published, getCircuitBreakerState(), getSourcesStatus());
    }

    public VulnerabilityEvent simulateDiscovery(SimulateRequest req) {
        int num = simCounter.getAndIncrement();
        String cve = (req != null && req.cveId() != null && !req.cveId().isBlank())
                ? req.cveId().trim().toUpperCase()
                : "CVE-2026-" + num;
        String source = (req != null && req.source() != null && !req.source().isBlank())
                ? req.source().trim().toUpperCase() : "CERT_PL";
        String vendor = (req != null && req.vendor() != null && !req.vendor().isBlank())
                ? req.vendor().trim() : "Spring";
        String severity = (req != null && req.severity() != null && !req.severity().isBlank())
                ? req.severity().trim().toUpperCase() : "CRITICAL";
        String title = (req != null && req.title() != null && !req.title().isBlank())
                ? req.title().trim()
                : cve + ": Critical Remote Code Execution in " + vendor + " Gateway";
        String description = (req != null && req.description() != null && !req.description().isBlank())
                ? req.description().trim()
                : "Test advisory generated locally for alert and queue verification.";
        Double cvss = (req != null && req.cvssScore() != null) ? req.cvssScore() : 9.8;
        String tags = (req != null && req.tags() != null && !req.tags().isBlank())
                ? req.tags().trim() : "spring,cve,zero-day";
        String url = (req != null && req.url() != null && !req.url().isBlank())
                ? req.url().trim() : "https://cert.pl/posts/" + cve.toLowerCase();

        VulnerabilityEvent event = new VulnerabilityEvent(
                cve, cve, title, description, source, vendor, severity, cvss, tags, url, Instant.now());
        publishEvent(event);
        log.info("Published test vulnerability event to RabbitMQ: {}", cve);
        return event;
    }

    public CircuitBreakerStatusResponse triggerFailureDemo() {
        FeedSource broken = new FeedSource(
                "BROKEN_VENDOR_FEED", "Unreachable Vendor Feed",
                "http://127.0.0.1:19999/non-existent-feed.xml",
                "RSS", "ExternalVendor", "test,timeout", true);
        try {
            fetcherService.fetchFromSource(broken);
        } catch (Exception ignored) {
        }
        statusMap.put(broken.id(), new SourceStatus(
                broken.id(), broken.name(), broken.url(), broken.format(), true, false,
                "FALLBACK", 0, Instant.now(), "Connection refused (fallback active)"));
        return getCircuitBreakerStatus();
    }

    public List<SourceStatus> getSourcesStatus() {
        Map<String, SourceStatus> ordered = new LinkedHashMap<>();
        for (FeedSourceEntity entity : sourceRepository.findAll()) {
            SourceStatus st = statusMap.getOrDefault(entity.getId(), toStatus(entity, "READY", 0, null, null));
            ordered.put(entity.getId(), toStatus(entity, st.lastStatus(), st.lastFetchedCount(), st.lastSyncAt(), st.lastError()));
        }
        if (statusMap.containsKey("BROKEN_VENDOR_FEED")) {
            ordered.put("BROKEN_VENDOR_FEED", statusMap.get("BROKEN_VENDOR_FEED"));
        }
        return new ArrayList<>(ordered.values());
    }

    public CircuitBreakerStatusResponse getCircuitBreakerStatus() {
        CircuitBreaker cb = circuitBreakerRegistry.circuitBreaker("externalFeed");
        CircuitBreaker.Metrics metrics = cb.getMetrics();
        Map<String, SourceStatus> snapshot = new LinkedHashMap<>();
        for (SourceStatus st : getSourcesStatus()) {
            snapshot.put(st.id(), st);
        }
        return new CircuitBreakerStatusResponse(
                cb.getName(),
                cb.getState().name(),
                metrics.getFailureRate(),
                metrics.getNumberOfFailedCalls(),
                metrics.getNumberOfSuccessfulCalls(),
                metrics.getNumberOfBufferedCalls(),
                snapshot
        );
    }

    private String getCircuitBreakerState() {
        return circuitBreakerRegistry.circuitBreaker("externalFeed").getState().name();
    }

    private void publishEvent(VulnerabilityEvent event) {
        rabbitTemplate.convertAndSend(CollectorConfig.EVENTS_EXCHANGE, CollectorConfig.VULN_DISCOVERED_KEY, event);
    }

    private FeedSource toDto(FeedSourceEntity e) {
        return new FeedSource(e.getId(), e.getName(), e.getUrl(), e.getFormat(),
                e.getDefaultVendor(), e.getDefaultTags(), e.isEnabled());
    }

    private SourceStatus toStatus(FeedSourceEntity e, String lastStatus, int count, Instant syncAt, String err) {
        return new SourceStatus(e.getId(), e.getName(), e.getUrl(), e.getFormat(),
                e.isEnabled(), e.isBuiltIn(), lastStatus, count, syncAt, err);
    }
}
