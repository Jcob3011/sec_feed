package pl.secfeed.notification.service;

import io.github.resilience4j.circuitbreaker.annotation.CircuitBreaker;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;
import pl.secfeed.notification.dto.NotificationDtos.WatchlistRuleDto;

import java.util.List;

@Service
public class WatchlistClientService {

    private static final Logger log = LoggerFactory.getLogger(WatchlistClientService.class);

    private final RestTemplate restTemplate;

    public WatchlistClientService(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    @CircuitBreaker(name = "userService", fallbackMethod = "fallbackWatchlists")
    public List<WatchlistRuleDto> fetchActiveWatchlists() {
        ResponseEntity<List<WatchlistRuleDto>> response = restTemplate.exchange(
                "http://user-service/api/v1/internal/watchlists",
                HttpMethod.GET,
                null,
                new ParameterizedTypeReference<>() {}
        );
        return response.getBody() != null ? response.getBody() : List.of();
    }

    @SuppressWarnings("unused")
    public List<WatchlistRuleDto> fallbackWatchlists(Throwable ex) {
        log.warn("Fallback triggered for user-service watchlists ({}): applying default CRITICAL rule",
                ex.getMessage());
        return List.of(new WatchlistRuleDto(
                0L, 1L, "soc-fallback@secfeed.local", "SOC Fallback",
                "Emergency CRITICAL Fallback Rule", "", "CRITICAL", null, null));
    }
}
