package pl.secfeed.user.controller;

import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import pl.secfeed.user.dto.UserDtos.InternalWatchlistDto;
import pl.secfeed.user.dto.UserDtos.WatchlistCreateRequest;
import pl.secfeed.user.model.WatchlistRule;
import pl.secfeed.user.service.UserAccountService;

import java.util.List;

@RestController
public class WatchlistController {

    private final UserAccountService userAccountService;

    public WatchlistController(UserAccountService userAccountService) {
        this.userAccountService = userAccountService;
    }

    @GetMapping("/api/v1/watchlists")
    public ResponseEntity<List<WatchlistRule>> getMyWatchlists(
            @RequestHeader(value = "X-User-Id", required = false) Long userId) {
        return ResponseEntity.ok(userAccountService.findWatchlists(userId));
    }

    @PostMapping("/api/v1/watchlists")
    public ResponseEntity<WatchlistRule> createWatchlist(
            @RequestHeader(value = "X-User-Id", required = false, defaultValue = "1") Long userId,
            @Valid @RequestBody WatchlistCreateRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(userAccountService.createWatchlist(userId, request));
    }

    @DeleteMapping("/api/v1/watchlists/{id}")
    public ResponseEntity<Void> deleteWatchlist(@PathVariable Long id) {
        userAccountService.deleteWatchlist(id);
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/api/v1/internal/watchlists")
    public ResponseEntity<List<InternalWatchlistDto>> getInternalActiveWatchlists() {
        return ResponseEntity.ok(userAccountService.findAllActiveWatchlistsForMatching());
    }
}
