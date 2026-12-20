package pl.secfeed.user.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import pl.secfeed.user.model.UserAccount;

import java.time.Instant;

public class UserDtos {

    public record RegisterRequest(
            @NotBlank(message = "Name is required") String name,
            @NotBlank(message = "Email is required") @Email(message = "Invalid email format") String email,
            @NotBlank(message = "Password is required") @Size(min = 6, message = "Password must be at least 6 characters") String password
    ) {}

    public record LoginRequest(
            @NotBlank(message = "Email is required") @Email String email,
            @NotBlank(message = "Password is required") String password
    ) {}

    public record UpdateUserRequest(
            @NotBlank String name,
            @Email String email,
            String role
    ) {}

    public record UserResponse(
            Long id,
            String name,
            String email,
            String role,
            Instant createdAt
    ) {
        public static UserResponse from(UserAccount user) {
            return new UserResponse(user.getId(), user.getName(), user.getEmail(), user.getRole(), user.getCreatedAt());
        }
    }

    public record AuthResponse(
            String token,
            String tokenType,
            UserResponse user
    ) {}

    public record WatchlistCreateRequest(
            @NotBlank(message = "Rule name is required") String name,
            String keyword,
            String minSeverity,
            String sourceFilter,
            String webhookUrl
    ) {}

    public record InternalWatchlistDto(
            Long ruleId,
            Long userId,
            String userEmail,
            String userName,
            String ruleName,
            String keyword,
            String minSeverity,
            String sourceFilter,
            String webhookUrl
    ) {}

    public record UserRegisteredEvent(
            Long userId,
            String name,
            String email,
            Instant registeredAt
    ) {}
}
