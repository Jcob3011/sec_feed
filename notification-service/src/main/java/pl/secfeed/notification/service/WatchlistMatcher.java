package pl.secfeed.notification.service;

import org.springframework.stereotype.Component;
import pl.secfeed.notification.dto.NotificationDtos.VulnerabilityEvent;
import pl.secfeed.notification.dto.NotificationDtos.WatchlistRuleDto;

@Component
public class WatchlistMatcher {

    public boolean matches(VulnerabilityEvent event, WatchlistRuleDto rule) {
        if (event == null || rule == null) {
            return false;
        }
        if (severityRank(event.severity()) < severityRank(rule.minSeverity())) {
            return false;
        }
        if (rule.sourceFilter() != null && !rule.sourceFilter().isBlank()) {
            if (event.source() == null || !event.source().equalsIgnoreCase(rule.sourceFilter().trim())) {
                return false;
            }
        }
        if (rule.keyword() != null && !rule.keyword().isBlank()) {
            String haystack = String.join(" ",
                    safe(event.cveId()),
                    safe(event.title()),
                    safe(event.description()),
                    safe(event.vendor()),
                    safe(event.tags()),
                    safe(event.source())
            ).toLowerCase();
            return haystack.contains(rule.keyword().trim().toLowerCase());
        }
        return true;
    }

    public int severityRank(String severity) {
        if (severity == null) return 2;
        return switch (severity.trim().toUpperCase()) {
            case "CRITICAL" -> 4;
            case "HIGH" -> 3;
            case "MEDIUM" -> 2;
            case "LOW" -> 1;
            default -> 0;
        };
    }

    private String safe(String s) {
        return s == null ? "" : s;
    }
}
