package pl.secfeed.user.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import pl.secfeed.user.model.UserAccount;

import java.util.Optional;

public interface UserRepository extends JpaRepository<UserAccount, Long> {
    Optional<UserAccount> findByEmailIgnoreCase(String email);
    boolean existsByEmailIgnoreCase(String email);
}
