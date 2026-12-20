package pl.secfeed.notification.service;

import org.junit.jupiter.api.Test;
import pl.secfeed.notification.dto.NotificationDtos.VulnerabilityEvent;
import pl.secfeed.notification.dto.NotificationDtos.WatchlistRuleDto;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class WatchlistMatcherTest {

    private final WatchlistMatcher matcher = new WatchlistMatcher();

    @Test
    void shouldMatchWhenKeywordSeverityAndSourceSatisfyRule() {
        VulnerabilityEvent event = new VulnerabilityEvent(
                "CVE-2026-1001", "CVE-2026-1001", "Critical Spring Boot RCE",
                "Remote code execution", "CERT_PL", "Spring", "CRITICAL", 9.8,
                "spring,java", "https://cert.pl", Instant.now());

        WatchlistRuleDto matchingRule = new WatchlistRuleDto(
                1L, 1L, "admin@secfeed.local", "Admin", "Spring Watch", "spring", "HIGH", "CERT_PL", null);
        WatchlistRuleDto wrongSourceRule = new WatchlistRuleDto(
                2L, 1L, "admin@secfeed.local", "Admin", "CISA Only", "spring", "LOW", "CISA_KEV", null);
        WatchlistRuleDto wrongKeywordRule = new WatchlistRuleDto(
                3L, 1L, "admin@secfeed.local", "Admin", "Fortinet Watch", "fortinet", "LOW", null, null);

        assertTrue(matcher.matches(event, matchingRule));
        assertFalse(matcher.matches(event, wrongSourceRule));
        assertFalse(matcher.matches(event, wrongKeywordRule));
    }

    @Test
    void shouldRejectLowerSeverityThanRuleThreshold() {
        VulnerabilityEvent mediumEvent = new VulnerabilityEvent(
                "CERT-1", null, "Medium Spring Warning",
                "Minor warning", "CERT_PL", "Spring", "MEDIUM", 5.0,
                "spring", "https://cert.pl", Instant.now());
        WatchlistRuleDto criticalOnly = new WatchlistRuleDto(
                1L, 1L, "admin@secfeed.local", "Admin", "Critical Spring", "spring", "CRITICAL", null, null);

        assertFalse(matcher.matches(mediumEvent, criticalOnly));
    }
}
