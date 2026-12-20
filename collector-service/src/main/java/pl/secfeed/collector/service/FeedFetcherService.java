package pl.secfeed.collector.service;

import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import io.github.resilience4j.retry.annotation.Retry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import pl.secfeed.collector.dto.CollectorDtos.FeedSource;
import pl.secfeed.collector.dto.CollectorDtos.VulnerabilityEvent;
import pl.secfeed.collector.parser.FeedParser;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Collections;
import java.util.List;

@Service
public class FeedFetcherService {

    private static final Logger log = LoggerFactory.getLogger(FeedFetcherService.class);

    private final HttpClient httpClient;
    private final FeedParser feedParser;

    public FeedFetcherService(HttpClient httpClient, FeedParser feedParser) {
        this.httpClient = httpClient;
        this.feedParser = feedParser;
    }

    @CircuitBreaker(name = "externalFeed", fallbackMethod = "fetchFallback")
    @Retry(name = "externalFeed")
    public List<VulnerabilityEvent> fetchFromSource(FeedSource source) throws Exception {
        log.info("Fetching feed [{}] from {}", source.id(), source.url());
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(source.url()))
                .timeout(Duration.ofSeconds(8))
                .header("User-Agent", "SecFeed-Collector/1.0")
                .GET()
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new IllegalStateException("HTTP " + response.statusCode() + " from " + source.url());
        }

        List<VulnerabilityEvent> parsed = feedParser.parse(source, response.body());
        log.info("Parsed {} items from source [{}]", parsed.size(), source.id());
        return parsed;
    }

    @SuppressWarnings("unused")
    public List<VulnerabilityEvent> fetchFallback(FeedSource source, Throwable ex) {
        log.warn("Fallback triggered for source [{}] ({}): {}",
                source.id(), source.url(), ex.getMessage());
        return Collections.emptyList();
    }
}
