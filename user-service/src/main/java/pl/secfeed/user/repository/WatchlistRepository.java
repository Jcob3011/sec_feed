package pl.secfeed.user.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import pl.secfeed.user.model.WatchlistRule;

import java.util.List;

public interface WatchlistRepository extends JpaRepository<WatchlistRule, Long> {
    List<WatchlistRule> findByUserIdOrderByCreatedAtDesc(Long userId);
    List<WatchlistRule> findByActiveTrue();
}
