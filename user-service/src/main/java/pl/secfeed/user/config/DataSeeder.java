package pl.secfeed.user.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import pl.secfeed.user.model.UserAccount;
import pl.secfeed.user.model.WatchlistRule;
import pl.secfeed.user.repository.UserRepository;
import pl.secfeed.user.repository.WatchlistRepository;

@Component
public class DataSeeder implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DataSeeder.class);

    private final UserRepository userRepository;
    private final WatchlistRepository watchlistRepository;
    private final PasswordEncoder passwordEncoder;

    public DataSeeder(UserRepository userRepository,
                      WatchlistRepository watchlistRepository,
                      PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.watchlistRepository = watchlistRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        if (userRepository.count() > 0) {
            return;
        }
        UserAccount admin = userRepository.save(new UserAccount(
                "Jakub Admin", "admin@secfeed.local", passwordEncoder.encode("Admin123!"), "ADMIN"));
        UserAccount analyst = userRepository.save(new UserAccount(
                "Anna SOC Analyst", "analyst@secfeed.local", passwordEncoder.encode("Analyst123!"), "ANALYST"));

        watchlistRepository.save(new WatchlistRule(
                admin.getId(), "Spring & Java Ecosystem", "Spring", "MEDIUM", null));
        watchlistRepository.save(new WatchlistRule(
                admin.getId(), "Critical Zero-Day CVEs", "CVE", "CRITICAL", null));
        watchlistRepository.save(new WatchlistRule(
                admin.getId(), "CERT Polska Biuletyny", "", "MEDIUM", "CERT_PL"));
        watchlistRepository.save(new WatchlistRule(
                analyst.getId(), "Linux & Containers", "Linux", "HIGH", null));

        log.info("Seeded default SecFeed users (admin@secfeed.local / Admin123!) and 4 watchlist rules");
    }
}
