package pl.secfeed.notification.service;

import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import pl.secfeed.notification.config.NotificationConfig;
import pl.secfeed.notification.dto.NotificationDtos.*;
import pl.secfeed.notification.model.AlertNotification;
import pl.secfeed.notification.repository.AlertNotificationRepository;

import java.time.Instant;
import java.util.List;

@Service
public class NotificationService {

    private static final Logger log = LoggerFactory.getLogger(NotificationService.class);

    private final AlertNotificationRepository repository;
    private final WatchlistClientService watchlistClient;
    private final WatchlistMatcher matcher;
    private final WebhookDeliveryService webhookDeliveryService;
    private final CircuitBreakerRegistry circuitBreakerRegistry;

    public NotificationService(AlertNotificationRepository repository,
                               WatchlistClientService watchlistClient,
                               WatchlistMatcher matcher,
                               WebhookDeliveryService webhookDeliveryService,
                               CircuitBreakerRegistry circuitBreakerRegistry) {
        this.repository = repository;
        this.watchlistClient = watchlistClient;
        this.matcher = matcher;
        this.webhookDeliveryService = webhookDeliveryService;
        this.circuitBreakerRegistry = circuitBreakerRegistry;
    }

    @RabbitListener(queues = NotificationConfig.VULN_ALERT_QUEUE)
    public void handleVulnerabilityEvent(VulnerabilityEvent event) {
        if (event == null || event.title() == null) {
            return;
        }
        List<WatchlistRuleDto> rules = watchlistClient.fetchActiveWatchlists();
        for (WatchlistRuleDto rule : rules) {
            if (matcher.matches(event, rule)) {
                if (event.externalId() != null && repository.existsByUserIdAndExternalIdAndMatchedRule(
                        rule.userId(), event.externalId(), rule.ruleName())) {
                    continue;
                }
                AlertNotification alert = new AlertNotification();
                alert.setUserId(rule.userId());
                alert.setRecipientEmail(rule.userEmail());
                alert.setType("VULNERABILITY_MATCH");
                alert.setMatchedRule(rule.ruleName());
                alert.setExternalId(event.externalId());
                alert.setCveId(event.cveId());
                alert.setSource(event.source());
                alert.setSeverity(event.severity());
                alert.setTitle(truncate(event.title(), 500));
                alert.setMessage(String.format("Matched watchlist '%s' [%s] from %s",
                        rule.ruleName(), event.severity(), event.source()));
                if (rule.webhookUrl() != null && !rule.webhookUrl().isBlank()) {
                    String status = webhookDeliveryService.deliver(rule.webhookUrl(), event, rule);
                    alert.setWebhookStatus(status);
                    alert.setWebhookSent("SENT".equals(status));
                } else {
                    alert.setWebhookStatus("NONE");
                    alert.setWebhookSent(false);
                }
                alert.setCreatedAt(Instant.now());
                repository.save(alert);

                log.info("[SECFEED ALERT] -> {} | Rule: '{}' | [{}] {} ({})",
                        rule.userEmail(), rule.ruleName(), event.severity(), event.title(), event.source());
            }
        }
    }

    @RabbitListener(queues = NotificationConfig.USER_ALERT_QUEUE)
    public void handleUserRegistered(UserRegisteredEvent event) {
        if (event == null) return;
        AlertNotification alert = new AlertNotification();
        alert.setUserId(event.userId());
        alert.setRecipientEmail(event.email());
        alert.setType("USER_WELCOME");
        alert.setMatchedRule("Onboarding");
        alert.setSource("USER_SERVICE");
        alert.setSeverity("INFO");
        alert.setTitle("Welcome to SecFeed, " + event.name() + "!");
        alert.setMessage("Your account is active. Configure watchlist rules to receive real-time CVE alerts.");
        alert.setCreatedAt(Instant.now());
        repository.save(alert);

        log.info("[SECFEED USER REGISTERED] -> {} ({}) welcomed via RabbitMQ", event.name(), event.email());
    }

    public List<AlertNotification> getAlerts(Long userId, String role, boolean unreadOnly) {
        List<AlertNotification> list;
        if (userId != null && !"ADMIN".equalsIgnoreCase(role)) {
            list = repository.findByUserIdOrderByCreatedAtDesc(userId);
        } else {
            list = repository.findAllByOrderByCreatedAtDesc();
        }
        if (unreadOnly) {
            return list.stream().filter(a -> !a.isReadFlag()).toList();
        }
        return list;
    }

    public AlertNotification markAsRead(Long id) {
        AlertNotification alert = repository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Notification not found: " + id));
        alert.setReadFlag(true);
        return repository.save(alert);
    }

    public void markAllAsRead(Long userId, String role) {
        List<AlertNotification> list = getAlerts(userId, role, true);
        list.forEach(a -> a.setReadFlag(true));
        repository.saveAll(list);
    }

    public NotificationStats getStats(Long userId, String role) {
        long total;
        long unread;
        if (userId != null && !"ADMIN".equalsIgnoreCase(role)) {
            total = repository.findByUserIdOrderByCreatedAtDesc(userId).size();
            unread = repository.countByUserIdAndReadFlagFalse(userId);
        } else {
            total = repository.count();
            unread = repository.countByReadFlagFalse();
        }
        String cbState = circuitBreakerRegistry.circuitBreaker("userService").getState().name();
        return new NotificationStats(total, unread, cbState);
    }

    private String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
