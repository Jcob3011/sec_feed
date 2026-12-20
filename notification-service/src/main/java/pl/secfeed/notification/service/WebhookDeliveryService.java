package pl.secfeed.notification.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import pl.secfeed.notification.dto.NotificationDtos.VulnerabilityEvent;
import pl.secfeed.notification.dto.NotificationDtos.WatchlistRuleDto;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

@Service
public class WebhookDeliveryService {

    private static final Logger log = LoggerFactory.getLogger(WebhookDeliveryService.class);

    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;

    public WebhookDeliveryService(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    public String deliver(String webhookUrl, VulnerabilityEvent event, WatchlistRuleDto rule) {
        if (webhookUrl == null || webhookUrl.isBlank()) {
            return "NONE";
        }
        String trimmed = webhookUrl.trim();
        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            return "INVALID_URL";
        }
        try {
            String cvePart = (event.cveId() != null && !event.cveId().isBlank()) ? ("[" + event.cveId() + "] ") : "";
            String linkPart = (event.url() != null && !event.url().isBlank()) ? ("\n" + event.url()) : "";
            String text = String.format("[SecFeed][%s] %s%s (Reguła: %s, Źródło: %s)%s",
                    event.severity(), cvePart, event.title(), rule.ruleName(), event.source(), linkPart);

            Map<String, Object> payload = new LinkedHashMap<>();
            if (trimmed.contains("discord.com") || trimmed.contains("discordapp.com")) {
                payload.put("content", text);
            } else {
                payload.put("text", text);
                payload.put("content", text);
            }

            String json = objectMapper.writeValueAsString(payload);
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(trimmed))
                    .timeout(Duration.ofSeconds(6))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .build();

            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                log.info("Webhook delivered successfully to {} (HTTP {})", trimmed, resp.statusCode());
                return "SENT";
            }
            log.warn("Webhook delivery returned HTTP {} for {}", resp.statusCode(), trimmed);
            return "FAILED_HTTP_" + resp.statusCode();
        } catch (Exception ex) {
            log.warn("Webhook delivery failed for {}: {}", trimmed, ex.getMessage());
            return "FAILED";
        }
    }
}
