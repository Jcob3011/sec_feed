package pl.secfeed.notification.model;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "alert_notifications")
public class AlertNotification {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long userId;

    @Column(nullable = false)
    private String recipientEmail;

    @Column(nullable = false)
    private String type;

    private String matchedRule;

    private String externalId;

    private String cveId;

    private String source;

    private String severity;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(length = 1024)
    private String message;

    @Column(nullable = false)
    private boolean readFlag = false;

    @Column(nullable = false)
    private boolean webhookSent = false;

    private String webhookStatus;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    public AlertNotification() {
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public Long getUserId() { return userId; }
    public void setUserId(Long userId) { this.userId = userId; }
    public String getRecipientEmail() { return recipientEmail; }
    public void setRecipientEmail(String recipientEmail) { this.recipientEmail = recipientEmail; }
    public String getType() { return type; }
    public void setType(String type) { this.type = type; }
    public String getMatchedRule() { return matchedRule; }
    public void setMatchedRule(String matchedRule) { this.matchedRule = matchedRule; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getCveId() { return cveId; }
    public void setCveId(String cveId) { this.cveId = cveId; }
    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
    public boolean isReadFlag() { return readFlag; }
    public void setReadFlag(boolean readFlag) { this.readFlag = readFlag; }
    public boolean isWebhookSent() { return webhookSent; }
    public void setWebhookSent(boolean webhookSent) { this.webhookSent = webhookSent; }
    public String getWebhookStatus() { return webhookStatus; }
    public void setWebhookStatus(String webhookStatus) { this.webhookStatus = webhookStatus; }
    public Instant getCreatedAt() { return createdAt; }
    public void setCreatedAt(Instant createdAt) { this.createdAt = createdAt; }
}
