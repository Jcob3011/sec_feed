package pl.secfeed.user.security;

import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Test;
import pl.secfeed.user.model.UserAccount;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    @Test
    void shouldGenerateAndParseValidJwtToken() {
        JwtService jwtService = new JwtService(
                "SecFeedLocalSigningKey2026_ChangeInProduction_32BytesMin!", 3600);
        UserAccount user = new UserAccount("Jan Kowalski", "jan@secfeed.local", "hash", "ANALYST");
        user.setId(42L);

        String token = jwtService.generateToken(user);
        assertNotNull(token);

        Claims claims = jwtService.parseToken(token);
        assertEquals("jan@secfeed.local", claims.getSubject());
        assertEquals(42, ((Number) claims.get("userId")).intValue());
        assertEquals("ANALYST", claims.get("role"));
    }
}
