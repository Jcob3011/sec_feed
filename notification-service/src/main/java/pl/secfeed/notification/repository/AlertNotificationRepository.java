package pl.secfeed.notification.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import pl.secfeed.notification.model.AlertNotification;

import java.util.List;

public interface AlertNotificationRepository extends JpaRepository<AlertNotification, Long> {
    List<AlertNotification> findAllByOrderByCreatedAtDesc();
    List<AlertNotification> findByUserIdOrderByCreatedAtDesc(Long userId);
    boolean existsByUserIdAndExternalIdAndMatchedRule(Long userId, String externalId, String matchedRule);
    long countByReadFlagFalse();
    long countByUserIdAndReadFlagFalse(Long userId);
}
