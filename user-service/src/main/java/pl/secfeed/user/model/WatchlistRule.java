package pl.secfeed.user.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "watchlist_rules")
public class WatchlistRule {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Long userId;

    @Column(nullable = false)
    private String name;

    @Column(nullable = false)
    private String keyword;

    @Column(nullable = false)
    private String minSeverity = "MEDIUM";

    private String sourceFilter;

    @Column(length = 1024)
    private String webhookUrl;

    @Column(nullable = false)
    private boolean active = true;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public WatchlistRule() {
    }

    public WatchlistRule(Long userId, String name, String keyword, String minSeverity, String sourceFilter) {
        this(userId, name, keyword, minSeverity, sourceFilter, null);
    }

    public WatchlistRule(Long userId, String name, String keyword, String minSeverity, String sourceFilter, String webhookUrl) {
        this.userId = userId;
        this.name = name;
        this.keyword = keyword;
        this.minSeverity = minSeverity != null ? minSeverity.toUpperCase() : "MEDIUM";
        this.sourceFilter = sourceFilter;
        this.webhookUrl = webhookUrl;
        this.active = true;
        this.createdAt = Instant.now();
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Long getUserId() { return userId; }
    public void setUserId(Long userId) { this.userId = userId; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getKeyword() { return keyword; }
    public void setKeyword(String keyword) { this.keyword = keyword; }
    public String getMinSeverity() { return minSeverity; }
    public void setMinSeverity(String minSeverity) { this.minSeverity = minSeverity; }
    public String getSourceFilter() { return sourceFilter; }
    public void setSourceFilter(String sourceFilter) { this.sourceFilter = sourceFilter; }
    public String getWebhookUrl() { return webhookUrl; }
    public void setWebhookUrl(String webhookUrl) { this.webhookUrl = webhookUrl; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
