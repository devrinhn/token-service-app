package hn.gob.sesal.adapter;

import hn.gob.sesal.request.ChangePasswordRequest;
import hn.gob.sesal.request.LoginRequest;
import hn.gob.sesal.response.*;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.security.oauth2.jwt.Jwt;

public interface AuthAdapter {
    record Tokens(Jwt access, String refresh, Instant sessionExpiry) {
        @Override
        public String toString() {
            return "Tokens[sessionExpiry=" + sessionExpiry + "]";
        }
    }

    Optional<Tokens> login(LoginRequest request, String address);
    void changePassword(ChangePasswordRequest request, Jwt jwt, String address);
    Tokens refresh(String token);
    void logout(String token);
    SessionResponse session(Jwt jwt);
    List<ApplicationResponse> applications(Jwt jwt);
    List<MenuResponse> menus(Jwt jwt, String application);
}
