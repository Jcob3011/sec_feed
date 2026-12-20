package pl.secfeed.collector.dto;

import jakarta.validation.constraints.NotBlank;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public class CollectorDtos {

    public record FeedSource(
            String id,
            String name,
            String url,
            String format,
            String defaultVendor,
            String defaultTags,
            boolean enabled
    ) {}

    public record CreateSourceRequest(
            @NotBlank(message = "Source code is required") String id,
            @NotBlank(message = "Source name is required") String name,
            @NotBlank(message = "Source URL is required") String url,
            String format,
            String defaultVendor,
            String defaultTags
    ) {}

    public record SourceStatus(
            String id,
            String name,
            String url,
            String format,
            boolean enabled,
            boolean builtIn,
            String lastStatus,
            int lastFetchedCount,
            Instant lastSyncAt,
            String lastError
    ) {}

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

    public record SimulateRequest(
            String cveId,
            String title,
            String description,
            String source,
            String vendor,
            String severity,
            Double cvssScore,
            String tags,
            String url
    ) {}

    public record SyncSummary(
            Instant syncedAt,
            int totalPublished,
            String circuitBreakerState,
            List<SourceStatus> sources
    ) {}

    public record CircuitBreakerStatusResponse(
            String name,
            String state,
            float failureRate,
            int numberOfFailedCalls,
            int numberOfSuccessfulCalls,
            int numberOfBufferedCalls,
            Map<String, SourceStatus> sources
    ) {}
}
