package pl.secfeed.notification.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import pl.secfeed.notification.dto.NotificationDtos.NotificationStats;
import pl.secfeed.notification.model.AlertNotification;
import pl.secfeed.notification.service.NotificationService;

import java.util.List;

@RestController
@RequestMapping("/api/v1/notifications")
public class NotificationController {

    private final NotificationService notificationService;

    public NotificationController(NotificationService notificationService) {
        this.notificationService = notificationService;
    }

    @GetMapping
    public ResponseEntity<List<AlertNotification>> getNotifications(
            @RequestHeader(value = "X-User-Id", required = false) Long userId,
            @RequestHeader(value = "X-User-Role", required = false) String role,
            @RequestParam(defaultValue = "false") boolean unreadOnly) {
        return ResponseEntity.ok(notificationService.getAlerts(userId, role, unreadOnly));
    }

    @GetMapping("/stats")
    public ResponseEntity<NotificationStats> getStats(
            @RequestHeader(value = "X-User-Id", required = false) Long userId,
            @RequestHeader(value = "X-User-Role", required = false) String role) {
        return ResponseEntity.ok(notificationService.getStats(userId, role));
    }

    @PatchMapping("/{id}/read")
    public ResponseEntity<AlertNotification> markAsRead(@PathVariable Long id) {
        return ResponseEntity.ok(notificationService.markAsRead(id));
    }

    @PatchMapping("/read-all")
    public ResponseEntity<Void> markAllAsRead(
            @RequestHeader(value = "X-User-Id", required = false) Long userId,
            @RequestHeader(value = "X-User-Role", required = false) String role) {
        notificationService.markAllAsRead(userId, role);
        return ResponseEntity.noContent().build();
    }
}
