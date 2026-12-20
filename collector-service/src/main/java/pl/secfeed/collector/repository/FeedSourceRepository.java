package pl.secfeed.collector.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import pl.secfeed.collector.model.FeedSourceEntity;

public interface FeedSourceRepository extends JpaRepository<FeedSourceEntity, String> {
}
