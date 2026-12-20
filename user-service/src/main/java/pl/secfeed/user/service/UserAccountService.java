package pl.secfeed.user.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import pl.secfeed.user.config.AppConfig;
import pl.secfeed.user.dto.UserDtos.*;
import pl.secfeed.user.model.UserAccount;
import pl.secfeed.user.model.WatchlistRule;
import pl.secfeed.user.repository.UserRepository;
import pl.secfeed.user.repository.WatchlistRepository;
import pl.secfeed.user.security.JwtService;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class UserAccountService {

    private static final Logger log = LoggerFactory.getLogger(UserAccountService.class);

    private final UserRepository userRepository;
    private final WatchlistRepository watchlistRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RabbitTemplate rabbitTemplate;

    public UserAccountService(UserRepository userRepository,
                              WatchlistRepository watchlistRepository,
                              PasswordEncoder passwordEncoder,
                              JwtService jwtService,
                              RabbitTemplate rabbitTemplate) {
        this.userRepository = userRepository;
        this.watchlistRepository = watchlistRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.rabbitTemplate = rabbitTemplate;
    }

    public AuthResponse register(RegisterRequest request) {
        if (userRepository.existsByEmailIgnoreCase(request.email())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "User with this email already exists");
        }
        UserAccount user = new UserAccount(
                request.name().trim(),
                request.email().trim().toLowerCase(),
                passwordEncoder.encode(request.password()),
                "ANALYST"
        );
        UserAccount saved = userRepository.save(user);

        try {
            UserRegisteredEvent event = new UserRegisteredEvent(
                    saved.getId(), saved.getName(), saved.getEmail(), saved.getCreatedAt());
            rabbitTemplate.convertAndSend(AppConfig.EVENTS_EXCHANGE, AppConfig.USER_REGISTERED_KEY, event);
            log.info("Published UserRegisteredEvent for user {}", saved.getEmail());
        } catch (Exception ex) {
            log.warn("Failed to publish UserRegisteredEvent to RabbitMQ: {}", ex.getMessage());
        }

        String token = jwtService.generateToken(saved);
        return new AuthResponse(token, "Bearer", UserResponse.from(saved));
    }

    public AuthResponse login(LoginRequest request) {
        UserAccount user = userRepository.findByEmailIgnoreCase(request.email().trim())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password"));
        if (!passwordEncoder.matches(request.password(), user.getPasswordHash())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid email or password");
        }
        String token = jwtService.generateToken(user);
        return new AuthResponse(token, "Bearer", UserResponse.from(user));
    }

    public List<UserResponse> findAllUsers() {
        return userRepository.findAll().stream().map(UserResponse::from).toList();
    }

    public UserResponse findUserById(Long id) {
        UserAccount user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + id));
        return UserResponse.from(user);
    }

    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        UserAccount user = userRepository.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + id));
        user.setName(request.name().trim());
        if (request.email() != null && !request.email().isBlank()) {
            user.setEmail(request.email().trim().toLowerCase());
        }
        if (request.role() != null && !request.role().isBlank()) {
            user.setRole(request.role().toUpperCase());
        }
        return UserResponse.from(userRepository.save(user));
    }

    public void deleteUser(Long id) {
        if (!userRepository.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found: " + id);
        }
        userRepository.deleteById(id);
    }

    public List<WatchlistRule> findWatchlists(Long userId) {
        if (userId != null) {
            return watchlistRepository.findByUserIdOrderByCreatedAtDesc(userId);
        }
        return watchlistRepository.findAll();
    }

    public WatchlistRule createWatchlist(Long userId, WatchlistCreateRequest request) {
        String keyword = request.keyword() != null ? request.keyword().trim() : "";
        String severity = (request.minSeverity() == null || request.minSeverity().isBlank())
                ? "MEDIUM" : request.minSeverity().trim().toUpperCase();
        String sourceFilter = (request.sourceFilter() != null && !request.sourceFilter().isBlank())
                ? request.sourceFilter().trim().toUpperCase() : null;
        String webhookUrl = (request.webhookUrl() != null && !request.webhookUrl().isBlank())
                ? request.webhookUrl().trim() : null;

        WatchlistRule rule = new WatchlistRule(userId, request.name().trim(), keyword, severity, sourceFilter, webhookUrl);
        return watchlistRepository.save(rule);
    }

    public void deleteWatchlist(Long id) {
        if (!watchlistRepository.existsById(id)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Watchlist rule not found: " + id);
        }
        watchlistRepository.deleteById(id);
    }

    public List<InternalWatchlistDto> findAllActiveWatchlistsForMatching() {
        Map<Long, UserAccount> usersById = userRepository.findAll().stream()
                .collect(Collectors.toMap(UserAccount::getId, Function.identity()));

        return watchlistRepository.findByActiveTrue().stream()
                .filter(rule -> usersById.containsKey(rule.getUserId()))
                .map(rule -> {
                    UserAccount u = usersById.get(rule.getUserId());
                    return new InternalWatchlistDto(
                            rule.getId(),
                            u.getId(),
                            u.getEmail(),
                            u.getName(),
                            rule.getName(),
                            rule.getKeyword(),
                            rule.getMinSeverity(),
                            rule.getSourceFilter(),
                            rule.getWebhookUrl()
                    );
                })
                .toList();
    }
}
