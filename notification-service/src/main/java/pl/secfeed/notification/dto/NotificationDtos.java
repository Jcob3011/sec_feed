package pl.secfeed.notification.dto;

import java.time.Instant;

public class NotificationDtos {

    public record VulnerabilityEvent(
            String externalId,
            String cveId,
            String title,
            String description,
            String source,
            String vendor,
            String severity,
            Double cvssScore,
            String tags,
            String url,
            Instant publishedAt
    ) {}

    public record UserRegisteredEvent(
            Long userId,
            String name,
            String email,
            Instant registeredAt
    ) {}

    public record WatchlistRuleDto(
            Long ruleId,
            Long userId,
            String userEmail,
            String userName,
            String ruleName,
            String keyword,
            String minSeverity,
            String sourceFilter,
            String webhookUrl
    ) {}

    public record NotificationStats(
            long total,
            long unread,
            String userServiceCircuitBreakerState
    ) {}
}
